package dev.revssh.android.adb

import dev.revssh.android.crypto.EnvelopeStore
import dev.revssh.android.crypto.KeystoreCrypto
import dev.revssh.android.crypto.SecretKeyProvider
import dev.revssh.android.shizuku.AdbKeyCodec
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

class LocalAdbProtocolAndCryptoTest {
    private class InMemoryEnvelope : EnvelopeStore {
        var data: ByteArray? = null
        override fun read(): ByteArray? = data
        override fun writeAtomic(bytes: ByteArray) { data = bytes.copyOf() }
        override fun delete() { data = null }
    }

    private fun aesKeyProvider(key: SecretKey): SecretKeyProvider =
        object : SecretKeyProvider {
            override fun getOrCreateKey(): SecretKey = key
        }

    private fun newAesKey(): SecretKey =
        KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    private fun testKeyMaterial(): LocalAdbKeyMaterial =
        LocalAdbKeyStore(KeystoreCrypto(aesKeyProvider(sharedTestAesKey)), InMemoryEnvelope()).getOrCreate()

    private fun indexOfSubarray(haystack: ByteArray, needle: ByteArray): Int {
        if (needle.isEmpty() || needle.size > haystack.size) return -1
        for (i in 0..(haystack.size - needle.size)) {
            var match = true
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) { match = false; break }
            }
            if (match) return i
        }
        return -1
    }

    private fun leBigInteger(bytes: ByteArray): BigInteger = BigInteger(1, bytes.reversedArray())

    @Test
    fun androidRsaPublicKeyBlobMatchesAosp524ByteLittleEndianLayout() {
        val gen = KeyPairGenerator.getInstance("RSA")
        gen.initialize(2048)
        val kp = gen.generateKeyPair()
        val pub = kp.public as java.security.interfaces.RSAPublicKey
        val pubB64 = AdbKeyCodec.androidPubB64FromRsaPublicKey(kp.public)
        assertEquals(700, pubB64.length)
        assertEquals(pubB64, AdbKeyCodec.validateAdbPubB64Strict(pubB64))

        val raw = Base64.getDecoder().decode(pubB64)
        assertEquals(524, raw.size)
        val bb = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        assertEquals(64, bb.getInt(0))
        val n0inv = bb.getInt(4).toLong() and 0xFFFFFFFFL
        val modulusBytes = ByteArray(256); System.arraycopy(raw, 8, modulusBytes, 0, 256)
        val rrBytes = ByteArray(256); System.arraycopy(raw, 264, rrBytes, 0, 256)
        val exponent = bb.getInt(520)

        assertEquals(pub.modulus, leBigInteger(modulusBytes))
        // AOSP n0inv = -n^{-1} mod 2^32, so n0inv * n == -1 == 2^32 - 1 (mod 2^32)
        val mod2_32 = BigInteger.ONE.shiftLeft(32)
        assertEquals(BigInteger.valueOf(0xFFFFFFFFL), BigInteger.valueOf(n0inv).multiply(leBigInteger(modulusBytes)).mod(mod2_32))
        assertEquals(BigInteger.ONE.shiftLeft(4096).mod(pub.modulus), leBigInteger(rrBytes))
        assertEquals(pub.publicExponent.toInt(), exponent)
    }

    @Test
    fun strictAdbPubKeyValidationFailsClosedOnAllMalformedShapes() {
        val valid = AdbKeyCodec.androidPubB64FromRsaPublicKey(
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public,
        )
        val wrongWordsBlob = ByteArray(524)
        ByteBuffer.wrap(wrongWordsBlob).order(ByteOrder.LITTLE_ENDIAN).putInt(32)
        val wrongWordsB64 = Base64.getEncoder().encodeToString(wrongWordsBlob)

        val invalid = listOf(
            "", "   ", "abc", "QAAA",
            "$valid user@host",
            "${valid.take(100)}\n${valid.drop(100)}",
            "${valid.take(100)} ${valid.drop(100)}",
            "ssh-rsa $valid",
            "not-a-base64-blob",
            Base64.getEncoder().encodeToString(ByteArray(523)),
            wrongWordsB64,
            valid.dropLast(1) + "A",
        )
        for (s in invalid) {
            assertTrue("expected rejection for input of len=${s.length}", runCatching {
                AdbKeyCodec.validateAdbPubB64Strict(s)
            }.isFailure)
        }
        assertEquals(valid, AdbKeyCodec.validateAdbPubB64Strict(" \n$valid\t "))

        val md5 = AdbKeyCodec.md5FingerprintHex(valid)
        assertEquals(47, md5.length)
        assertTrue(md5.all { it.isDigit() || it in 'A'..'F' || it == ':' })
    }

    @Test
    fun aAuthSignatureIsDigestInfoPlusRawTokenNeverDoubleHashed() {
        val gen = KeyPairGenerator.getInstance("RSA"); gen.initialize(2048)
        val kp = gen.generateKeyPair()
        val token = ByteArray(20) { (it * 7 + 3).toByte() }

        val sig = AdbWireCodec.signAuthToken(kp.private, token)
        assertEquals(256, sig.size)

        val decrypt = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        decrypt.init(Cipher.DECRYPT_MODE, kp.public)
        val block = decrypt.doFinal(sig)
        assertEquals(35, block.size)

        val expectedPrefix = byteArrayOf(
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14,
        )
        assertArrayEquals(expectedPrefix, block.copyOfRange(0, 15))
        assertArrayEquals(token, block.copyOfRange(15, 35))

        val doubleHashedToken = MessageDigest.getInstance("SHA-1").digest(token)
        assertFalse(
            "token inside signature block must NOT be pre-hashed with SHA-1",
            block.copyOfRange(15, 35).contentEquals(doubleHashedToken),
        )
        assertTrue(runCatching { AdbWireCodec.signAuthToken(kp.private, ByteArray(19)) }.isFailure)
        assertTrue(runCatching { AdbWireCodec.signAuthToken(kp.private, ByteArray(21)) }.isFailure)
    }

    @Test
    fun adbWireFramingRoundTripAndRejectsBadHeader() {
        val out = ByteArrayOutputStream()
        AdbWireCodec.writePacket(out, AdbWireCodec.A_CNXN, 0x01000001, 262144, "host::features=".toByteArray())
        AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, 1, 0, ByteArray(20) { it.toByte() })

        val inp = ByteArrayInputStream(out.toByteArray())
        val p1 = AdbWireCodec.readPacket(inp)!!
        assertEquals(AdbWireCodec.A_CNXN, p1.command)
        assertEquals("host::features=", String(p1.data, StandardCharsets.UTF_8))
        val p2 = AdbWireCodec.readPacket(inp)!!
        assertEquals(AdbWireCodec.A_AUTH, p2.command)
        assertEquals(null, AdbWireCodec.readPacket(inp))

        val badMagic = out.toByteArray()
        badMagic[20] = (badMagic[20].toInt() xor 0xFF).toByte()
        assertTrue(runCatching { AdbWireCodec.readPacket(ByteArrayInputStream(badMagic)) }.isFailure)

        // Oversized payload length in header fails closed before allocation.
        val hugeLen = ByteArray(24)
        ByteBuffer.wrap(hugeLen).order(ByteOrder.LITTLE_ENDIAN).putInt(0, AdbWireCodec.A_CNXN)
            .putInt(12, 64 * 1024 * 1024).putInt(20, AdbWireCodec.A_CNXN.inv())
        assertTrue(runCatching { AdbWireCodec.readPacket(ByteArrayInputStream(hugeLen)) }.isFailure)
    }

    @Test
    fun localAdbKeyStorePersistsOnlyEncryptedEnvelopeAndReloadsSameKey() {
        val env = InMemoryEnvelope()
        val crypto = KeystoreCrypto(aesKeyProvider(newAesKey()))
        val ks1 = LocalAdbKeyStore(crypto, env)
        val m1 = ks1.getOrCreate()
        val m2 = ks1.getOrCreate()
        assertEquals(m1.pubB64, m2.pubB64)

        val stored = env.data!!
        assertTrue(stored.isNotEmpty())
        assertEquals(-1, indexOfSubarray(stored, m1.privateKey.encoded))

        val ks2 = LocalAdbKeyStore(crypto, env)
        val reloaded = ks2.getOrCreate()
        assertEquals(m1.pubB64, reloaded.pubB64)
        assertArrayEquals(m1.privateKey.encoded, reloaded.privateKey.encoded)
        assertEquals(700, reloaded.pubB64.length)

        m1.cert.verify(m1.publicKey)
        assertTrue(m1.cert.subjectX500Principal.name.contains("Adb"))
        assertEquals(524, Base64.getDecoder().decode(m1.pubB64).size)
    }

    private fun startServer(handler: (Socket) -> Unit): Triple<ServerSocket, Thread, AtomicReference<Throwable?>> {
        val ss = ServerSocket()
        ss.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
        val err = AtomicReference<Throwable?>(null)
        val t = Thread {
            try {
                val s = ss.accept()
                s.soTimeout = 5000
                try { handler(s) } finally { runCatching { s.close() } }
            } catch (e: Throwable) {
                err.set(e)
            }
        }
        t.isDaemon = true
        t.start()
        return Triple(ss, t, err)
    }

    @Test
    fun legacyAdbClientSignsDigestInfoAndExecutesServiceOverLoopbackSocket() {
        val km = testKeyMaterial()
        val token = ByteArray(20) { (it + 11).toByte() }
        val (ss, t, err) = startServer { s ->
            val out = s.getOutputStream()
            val inp = s.getInputStream()
            val cnxn = AdbWireCodec.readPacket(inp)!!
            assertEquals(AdbWireCodec.A_CNXN, cnxn.command)

            AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, AdbWireCodec.ADB_AUTH_TOKEN, 0, token)
            val auth = AdbWireCodec.readPacket(inp)!!
            assertEquals(AdbWireCodec.A_AUTH, auth.command)
            assertEquals(AdbWireCodec.ADB_AUTH_SIGNATURE, auth.arg0)

            val dec = Cipher.getInstance("RSA/ECB/PKCS1Padding")
            dec.init(Cipher.DECRYPT_MODE, km.publicKey)
            val plain = dec.doFinal(auth.data)
            assertEquals(35, plain.size)
            assertArrayEquals(token, plain.copyOfRange(15, 35))

            AdbWireCodec.writePacket(out, AdbWireCodec.A_CNXN, 0x01000001, 262144, "device::fakeAdb".toByteArray())

            val open = AdbWireCodec.readPacket(inp)!!
            assertEquals(AdbWireCodec.A_OPEN, open.command)
            assertEquals("shell:echo HELLO\u0000", String(open.data, StandardCharsets.UTF_8))
            AdbWireCodec.writePacket(out, AdbWireCodec.A_OKAY, 77, open.arg0, ByteArray(0))
            AdbWireCodec.writePacket(out, AdbWireCodec.A_WRTE, 77, open.arg0, "HELLO\n".toByteArray())
            AdbWireCodec.writePacket(out, AdbWireCodec.A_CLSE, 77, open.arg0, ByteArray(0))
            // Drain client's CLSE acknowledgment before closing so no unread data triggers TCP RST.
            try { AdbWireCodec.readPacket(inp) } catch (_: Exception) {}
        }

        try {
            val client = LocalAdbClient(km)
            val session = client.connectLegacy(ss.localPort, allowOwnKeyOffer = false)
            assertTrue(session.banner.contains("fakeAdb"))
            val r = session.callServiceBlocking("shell:echo HELLO", 3000L)
            assertEquals("HELLO\n", r.text)
            assertTrue(r.cleanClose)
            assertFalse(r.eof)
            assertFalse(r.timeout)
            session.close()
            t.join(3000L)
            err.get()?.let { throw AssertionError("server thread failed", it) }
        } finally {
            ss.close()
        }
    }

    @Test
    fun nonIntrusiveLegacyProbeNeverTriggersPublicKeyPrompt() {
        val km = testKeyMaterial()
        val sawOffer = AtomicBoolean(false)
        val (ss, t, err) = startServer { s ->
            val out = s.getOutputStream(); val inp = s.getInputStream()
            AdbWireCodec.readPacket(inp)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, 1, 0, ByteArray(20) { 1 })
            val sig = AdbWireCodec.readPacket(inp)
            assertEquals(AdbWireCodec.ADB_AUTH_SIGNATURE, sig?.arg0)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, 1, 0, ByteArray(20) { 2 })
            try {
                while (true) {
                    val p = AdbWireCodec.readPacket(inp) ?: break
                    if (p.command == AdbWireCodec.A_AUTH && p.arg0 == AdbWireCodec.ADB_AUTH_RSAPUBLICKEY) {
                        sawOffer.set(true)
                    }
                }
            } catch (_: java.io.IOException) {
                // Socket close from client expected.
            }
        }
        try {
            val client = LocalAdbClient(km)
            assertTrue(runCatching { client.connectLegacy(ss.localPort, allowOwnKeyOffer = false) }.isFailure)
            t.join(3000L)
            err.get()?.let { throw AssertionError("server thread failed", it) }
            assertFalse("non-intrusive probe must never send RSAPUBLICKEY (would trigger PK dialog)", sawOffer.get())
        } finally {
            ss.close()
        }
    }

    @Test
    fun pkPromptAuthorizationSendsDummySignatureThenOfferedKeyAndPollsUntilCnxn(): Unit = runBlocking {
        val km = testKeyMaterial()
        val cloudGen = KeyPairGenerator.getInstance("RSA"); cloudGen.initialize(2048)
        val cloudPubB64 = AdbKeyCodec.androidPubB64FromRsaPublicKey(cloudGen.generateKeyPair().public)
        assertNotEquals(km.pubB64, cloudPubB64)

        val attempts = java.util.concurrent.atomic.AtomicInteger(0)
        val sawOfferedCloudKey = AtomicReference<String?>(null)
        val (ss, t, err) = startServer { s ->
            val out = s.getOutputStream(); val inp = s.getInputStream()
            AdbWireCodec.readPacket(inp)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, 1, 0, ByteArray(20) { 7 })
            val sig1 = AdbWireCodec.readPacket(inp)!!
            assertEquals(AdbWireCodec.ADB_AUTH_SIGNATURE, sig1.arg0)
            assertTrue("first signature in PK-prompt flow must be invalid dummy signature",
                sig1.data.all { it == 0x5A.toByte() })
            AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, 1, 0, ByteArray(20) { 8 })

            val pubPkt = AdbWireCodec.readPacket(inp)!!
            assertEquals(AdbWireCodec.A_AUTH, pubPkt.command)
            assertEquals(AdbWireCodec.ADB_AUTH_RSAPUBLICKEY, pubPkt.arg0)
            val keyLine = String(pubPkt.data, StandardCharsets.UTF_8).trim()
            sawOfferedCloudKey.set(keyLine.split(Regex("\\s+"))[0])

            Thread.sleep(550L) // Allow client poll loop to invoke pkAttempt multiple times.
            AdbWireCodec.writePacket(out, AdbWireCodec.A_CNXN, 0x01000001, 262144, "device::pkOk".toByteArray())
            try { AdbWireCodec.readPacket(inp) } catch (_: Exception) {}
        }

        try {
            val client = LocalAdbClient(km)
            val ok = client.authorizeViaPkPrompt(
                port = ss.localPort,
                pubB64ToOffer = cloudPubB64,
                comment = "revssh-android",
                timeoutMs = 4000L,
                pkAttempt = { attempts.incrementAndGet() },
            )
            assertTrue(ok)
            assertEquals(cloudPubB64, sawOfferedCloudKey.get())
            assertTrue("pkAttempt should be polled repeatedly during PK window, got ${attempts.get()}", attempts.get() >= 2)
            t.join(3000L)
            err.get()?.let { throw AssertionError("server thread failed", it) }
        } finally {
            ss.close()
        }
    }

    private fun buildTlsServerContext(rejectClientCerts: Boolean): SSLContext {
        val gen = KeyPairGenerator.getInstance("RSA"); gen.initialize(2048)
        val kp = gen.generateKeyPair()
        val cert = AospX509Cert.buildSelfSigned(kp)
        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        ks.setKeyEntry("srv", kp.private, null, arrayOf(cert))
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, null)
        val trust: Array<javax.net.ssl.TrustManager>? = if (rejectClientCerts) {
            arrayOf(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {
                    throw CertificateException("reject test client cert")
                }
                override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
        } else {
            null
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(kmf.keyManagers, trust, SecureRandom())
        return ctx
    }

    private fun startStlsServer(useClientAuth: Boolean, rejectClientCerts: Boolean): ServerSocket {
        val serverCtx = buildTlsServerContext(rejectClientCerts)
        val rawServer = ServerSocket()
        rawServer.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
        val t = Thread {
            try {
                val raw = rawServer.accept()
                raw.soTimeout = 5000
                try {
                    val inp = raw.getInputStream()
                    val out = raw.getOutputStream()
                    val first = AdbWireCodec.readPacket(inp)
                    if (first?.command == AdbWireCodec.A_CNXN) {
                        AdbWireCodec.writePacket(out, AdbWireCodec.A_STLS, AdbWireCodec.A_STLS_VERSION, 0, ByteArray(0))
                        val stlsReply = AdbWireCodec.readPacket(inp)
                        if (stlsReply?.command == AdbWireCodec.A_STLS) {
                            val ssl = serverCtx.socketFactory.createSocket(raw, "127.0.0.1", raw.localPort, true) as SSLSocket
                            ssl.useClientMode = false
                            ssl.enabledProtocols = arrayOf("TLSv1.3")
                            ssl.needClientAuth = useClientAuth
                            try {
                                ssl.startHandshake()
                                AdbWireCodec.writePacket(
                                    ssl.outputStream, AdbWireCodec.A_CNXN, 0x01000001, 262144,
                                    "device::tlsMock".toByteArray(StandardCharsets.UTF_8),
                                )
                                val open = AdbWireCodec.readPacket(ssl.inputStream)
                                if (open != null && open.command == AdbWireCodec.A_OPEN) {
                                    AdbWireCodec.writePacket(ssl.outputStream, AdbWireCodec.A_OKAY, 5, open.arg0, ByteArray(0))
                                    AdbWireCodec.writePacket(ssl.outputStream, AdbWireCodec.A_WRTE, 5, open.arg0, "OK_TLS".toByteArray())
                                    AdbWireCodec.writePacket(ssl.outputStream, AdbWireCodec.A_CLSE, 5, open.arg0, ByteArray(0))
                                }
                            } finally {
                                runCatching { ssl.close() }
                            }
                        }
                    }
                } finally {
                    runCatching { raw.close() }
                }
            } catch (_: Throwable) {
                // Handshake/alert close on negative test path is expected; main test asserts client result.
            }
        }
        t.isDaemon = true
        t.start()
        return rawServer
    }

    @Test
    fun stlsClientCompletesUpgradeAndReadsDeviceCnxnFirst() {
        val ss = startStlsServer(useClientAuth = false, rejectClientCerts = false)
        try {
            val km = testKeyMaterial()
            val client = LocalAdbClient(km)
            val session = client.connectStls(ss.localPort, connectTimeoutMs = 3000, handshakeTimeoutMs = 6000)
            assertTrue(session.banner.contains("tlsMock"))
            val r = session.callServiceBlocking("shell:echo OK", 3000L)
            assertEquals("OK_TLS", r.text)
            session.close()
        } finally {
            ss.close()
        }
    }

    @Test
    fun stlsClientFailsClosedWhenServerRejectsClientCertificate() {
        val ss = startStlsServer(useClientAuth = true, rejectClientCerts = true)
        try {
            val km = testKeyMaterial()
            val client = LocalAdbClient(km)
            val result = runCatching { client.connectStls(ss.localPort, connectTimeoutMs = 2000, handshakeTimeoutMs = 4000) }
            assertTrue("untrusted client cert on A_STLS must fail closed, not return session", result.isFailure)
        } finally {
            ss.close()
        }
    }

    private companion object {
        val sharedTestAesKey: SecretKey by lazy { newAesKeyStatic() }

        fun newAesKeyStatic(): SecretKey =
            KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    }
}
