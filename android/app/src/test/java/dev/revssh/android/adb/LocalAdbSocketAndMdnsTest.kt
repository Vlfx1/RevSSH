package dev.revssh.android.adb

import dev.revssh.android.crypto.EnvelopeStore
import dev.revssh.android.crypto.KeystoreCrypto
import dev.revssh.android.crypto.SecretKeyProvider
import dev.revssh.android.shizuku.AdbKeyCodec
import dev.revssh.android.shizuku.UserServiceBusinessException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class LocalAdbSocketAndMdnsTest {
    private class InMemoryEnvelope : EnvelopeStore {
        var data: ByteArray? = null
        override fun read(): ByteArray? = data
        override fun writeAtomic(bytes: ByteArray) { data = bytes.copyOf() }
        override fun delete() { data = null }
    }

    private class TrackingSocket : Socket() {
        var closeCalled = false
        override fun close() {
            closeCalled = true
            super.close()
        }
    }

    private fun testKeyMaterial(): LocalAdbKeyMaterial {
        val aesKey: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val crypto = KeystoreCrypto(object : SecretKeyProvider {
            override fun getOrCreateKey(): SecretKey = aesKey
        })
        return LocalAdbKeyStore(crypto, InMemoryEnvelope()).getOrCreate()
    }

    private fun loopbackOpener(recorder: MutableList<TrackingSocket>) = RawSocketOpener { port, ct, so ->
        TrackingSocket().apply {
            tcpNoDelay = true
            connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), ct)
            soTimeout = so
            recorder += this
        }
    }

    private fun bindLoopbackServer(): ServerSocket =
        ServerSocket().apply { bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0)) }

    private fun runDaemonServer(ss: ServerSocket, body: (Socket) -> Unit): Thread {
        val t = Thread {
            try {
                val s = ss.accept()
                s.soTimeout = 8000
                try { body(s) } finally { runCatching { s.close() } }
            } catch (_: Throwable) {
            }
        }
        t.isDaemon = true
        t.start()
        return t
    }

    private fun serverSslContext(rejectClient: Boolean): SSLContext {
        val gen = KeyPairGenerator.getInstance("RSA"); gen.initialize(2048)
        val kp = gen.generateKeyPair()
        val cert = AospX509Cert.buildSelfSigned(kp)
        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        ks.setKeyEntry("srv", kp.private, null, arrayOf(cert))
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, null)
        val trust: Array<TrustManager>? = if (rejectClient) {
            arrayOf(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {
                    throw CertificateException("reject client")
                }
                override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
        } else {
            null
        }
        return SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, trust, SecureRandom()) }
    }

    @Test
    fun stlsSuccessSessionCloseClosesUnderlyingRawSocketEvenIfAutoCloseFalse() {
        val ss = bindLoopbackServer()
        val srvCtx = serverSslContext(rejectClient = false)
        val rawList = mutableListOf<TrackingSocket>()
        val t = runDaemonServer(ss) { s ->
            val inp = s.getInputStream(); val out = s.getOutputStream()
            AdbWireCodec.readPacket(inp)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_STLS, AdbWireCodec.A_STLS_VERSION, 0, ByteArray(0))
            AdbWireCodec.readPacket(inp)
            val ssl = srvCtx.socketFactory.createSocket(s, "127.0.0.1", s.localPort, true) as SSLSocket
            ssl.useClientMode = false
            ssl.enabledProtocols = arrayOf("TLSv1.3")
            ssl.startHandshake()
            AdbWireCodec.writePacket(ssl.outputStream, AdbWireCodec.A_CNXN, 0x01000001, 262144, "device::tlsRaw".toByteArray())
            try {
                ssl.soTimeout = 2000
                while (AdbWireCodec.readPacket(ssl.inputStream) != null) Unit
            } catch (_: Throwable) {}
            runCatching { ssl.close() }
        }
        try {
            val client = LocalAdbClient(testKeyMaterial(), loopbackOpener(rawList))
            // Session must close underlying raw socket on success + close().
            val session = client.connectStls(ss.localPort, connectTimeoutMs = 3000, handshakeTimeoutMs = 6000)
            assertEquals(1, rawList.size)
            val raw = rawList[0]
            assertFalse(raw.isClosed)
            session.close()
            assertTrue("raw socket must be closed after session.close()", raw.isClosed)
            assertTrue(raw.closeCalled)
            t.join(3000)
        } finally {
            ss.close()
        }

        // Additionally prove LocalAdbSession.close() closes raw even if wrapper used autoClose=false.
        val ss2 = bindLoopbackServer()
        val t2 = runDaemonServer(ss2) { s ->
            val inp = s.getInputStream(); val out = s.getOutputStream()
            AdbWireCodec.readPacket(inp)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_STLS, AdbWireCodec.A_STLS_VERSION, 0, ByteArray(0))
            AdbWireCodec.readPacket(inp)
            val ssl = srvCtx.socketFactory.createSocket(s, "127.0.0.1", s.localPort, true) as SSLSocket
            ssl.useClientMode = false
            ssl.enabledProtocols = arrayOf("TLSv1.3")
            ssl.startHandshake()
            AdbWireCodec.writePacket(ssl.outputStream, AdbWireCodec.A_CNXN, 0x01000001, 262144, "device::tlsRaw2".toByteArray())
            runCatching { ssl.close() }
        }
        try {
            val rawList2 = mutableListOf<TrackingSocket>()
            val nonAutoCloseWrapper = StlsSocketWrapper { raw, host, port ->
                val tm = object : X509TrustManager {
                    override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                    override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                }
                val ctx = SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(tm), SecureRandom()) }
                ctx.socketFactory.createSocket(raw, host, port, false) as SSLSocket
            }
            val client2 = LocalAdbClient(testKeyMaterial(), loopbackOpener(rawList2), nonAutoCloseWrapper)
            val session2 = client2.connectStls(ss2.localPort, connectTimeoutMs = 3000, handshakeTimeoutMs = 6000)
            val raw2 = rawList2.single()
            session2.close()
            assertTrue("extraClose must close raw even when SSLSocket autoClose=false", raw2.isClosed)
            t2.join(3000)
        } finally {
            ss2.close()
        }
    }

    @Test
    fun stlsHandshakeFailureClosesRawSocket() {
        val ss = bindLoopbackServer()
        runDaemonServer(ss) { s ->
            val inp = s.getInputStream(); val out = s.getOutputStream()
            AdbWireCodec.readPacket(inp)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_STLS, AdbWireCodec.A_STLS_VERSION, 0, ByteArray(0))
            AdbWireCodec.readPacket(inp)
            // Close abruptly before TLS handshake so client handshake fails.
        }
        val rawList = mutableListOf<TrackingSocket>()
        try {
            val client = LocalAdbClient(testKeyMaterial(), loopbackOpener(rawList))
            val r = runCatching { client.connectStls(ss.localPort, connectTimeoutMs = 2000, handshakeTimeoutMs = 3000) }
            assertTrue(r.isFailure)
            val raw = rawList.single()
            assertTrue("raw socket must be closed on handshake failure", raw.isClosed)
            assertTrue(raw.closeCalled)
        } finally {
            ss.close()
        }
    }

    @Test
    fun stlsPostHandshakeAlertOrCloseBeforeCnxnClosesRawSocket() {
        // Path A: post-handshake server closes TLS immediately without sending A_CNXN -> EOFException in post-TLS read.
        val ss = bindLoopbackServer()
        val srvCtx = serverSslContext(rejectClient = false)
        runDaemonServer(ss) { s ->
            val inp = s.getInputStream(); val out = s.getOutputStream()
            AdbWireCodec.readPacket(inp)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_STLS, AdbWireCodec.A_STLS_VERSION, 0, ByteArray(0))
            AdbWireCodec.readPacket(inp)
            val ssl = srvCtx.socketFactory.createSocket(s, "127.0.0.1", s.localPort, true) as SSLSocket
            ssl.useClientMode = false
            ssl.enabledProtocols = arrayOf("TLSv1.3")
            ssl.startHandshake()
            // Close TLS right after handshake (SSLException/EOF during first post-TLS A_CNXN read).
            ssl.close()
        }
        val rawList = mutableListOf<TrackingSocket>()
        try {
            val client = LocalAdbClient(testKeyMaterial(), loopbackOpener(rawList))
            val r = runCatching { client.connectStls(ss.localPort, connectTimeoutMs = 2000, handshakeTimeoutMs = 4000) }
            assertTrue("post-TLS EOF/alert must fail connectStls", r.isFailure)
            val raw = rawList.single()
            assertTrue("raw socket must be closed after post-TLS failure, isClosed=${raw.isClosed}", raw.isClosed)
        } finally {
            ss.close()
        }
    }

    // ---- P1-2(b): MdnsTlsPortResolver exactly-once cleanup on four paths ----

    private class FakeMdnsSession : MdnsDiscoverySession {
        @Volatile var callbacks: MdnsCallbacks? = null
        var stopCalls = 0
        var releaseCalls = 0
        val resolveCalls = mutableListOf<Any>()
        var startError: Throwable? = null
        var autoStartFailed = false

        override fun start(callbacks: MdnsCallbacks) {
            this.callbacks = callbacks
            startError?.let { throw it }
            if (autoStartFailed) callbacks.onStartFailed()
        }

        override fun resolveService(serviceHandle: Any) {
            resolveCalls += serviceHandle
        }

        override fun stopServiceDiscovery() { stopCalls++ }
        override fun releaseMulticastLock() { releaseCalls++ }

        fun assertCleanedOnce() {
            assertEquals("stopServiceDiscovery must be called exactly once", 1, stopCalls)
            assertEquals("releaseMulticastLock must be called exactly once", 1, releaseCalls)
        }
    }

    @Test
    fun mdnsNormalResolvedPortCleansUpExactlyOnce() = runBlocking {
        val session = FakeMdnsSession()
        val resolver = MdnsTlsPortResolver(session)
        val deferred = async { resolver.resolveTlsPort(3000L) }
        withTimeout(2000L) { while (session.callbacks == null) yield() }
        val cb = session.callbacks!!
        cb.onFound("svc-1")
        assertEquals(listOf("svc-1"), session.resolveCalls)
        cb.onResolved(43210)
        assertEquals(43210, withTimeout(3000L) { deferred.await() })
        session.assertCleanedOnce()
        // Late duplicate callbacks must not trigger extra cleanup.
        cb.onResolved(11111)
        cb.onStartFailed()
        session.assertCleanedOnce()
    }

    @Test
    fun mdnsNonPositiveResolvedPortResetsResolveInFlightThenCleansUpOnceOnSuccess() = runBlocking {
        val session = FakeMdnsSession()
        val resolver = MdnsTlsPortResolver(session)
        val deferred = async { resolver.resolveTlsPort(3000L) }
        withTimeout(2000L) { while (session.callbacks == null) yield() }
        val cb = session.callbacks!!
        cb.onFound("svc-A")
        cb.onFound("svc-B") // must be ignored while resolveInFlight true
        assertEquals(listOf("svc-A"), session.resolveCalls)

        cb.onResolved(0) // invalid port resets resolveInFlight, does NOT cleanup early
        assertEquals(0, session.stopCalls)
        assertEquals(0, session.releaseCalls)

        cb.onFound("svc-C")
        assertEquals(listOf("svc-A", "svc-C"), session.resolveCalls)
        cb.onResolved(-1) // still invalid -> reset again
        cb.onResolveFailed() // also resets cleanly
        cb.onFound("svc-D")
        cb.onResolved(45678)
        assertEquals(45678, withTimeout(3000L) { deferred.await() })
        session.assertCleanedOnce()
    }

    @Test
    fun mdnsTimeoutPathCleansUpExactlyOnce() = runBlocking {
        val session = FakeMdnsSession()
        val resolver = MdnsTlsPortResolver(session)
        val result = resolver.resolveTlsPort(60L)
        assertNull(result)
        session.assertCleanedOnce()
    }

    @Test
    fun mdnsStartFailedAndExceptionPathsCleanUpExactlyOnce() = runBlocking {
        val s1 = FakeMdnsSession().apply { autoStartFailed = true }
        assertNull(MdnsTlsPortResolver(s1).resolveTlsPort(2000L))
        s1.assertCleanedOnce()

        val s2 = FakeMdnsSession().apply { startError = IllegalStateException("nsd crashed") }
        assertNull(MdnsTlsPortResolver(s2).resolveTlsPort(2000L))
        s2.assertCleanedOnce()

        assertNull(MdnsTlsPortResolver(null).resolveTlsPort(100L))
    }

    // ---- P2-D: callServiceBlocking full timeoutMs & ResumablePacketReader offset preservation ----

    private class ChunkyInputStream(chunks: List<Any>) : InputStream() {
        private val queue = ArrayDeque(chunks)

        override fun read(): Int {
            val b = ByteArray(1)
            val n = read(b, 0, 1)
            return if (n < 0) -1 else b[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (queue.isEmpty()) return -1
            val next = queue.removeFirst()
            if (next == "TIMEOUT") throw SocketTimeoutException("injected slice timeout")
            val bytes = next as ByteArray
            val n = minOf(len, bytes.size)
            System.arraycopy(bytes, 0, b, off, n)
            if (n < bytes.size) queue.addFirst(bytes.copyOfRange(n, bytes.size))
            return n
        }
    }

    @Test
    fun resumablePacketReaderSurvivesHeaderAndBodyTimeoutSlicesWithoutLosingBytes() {
        val payload = "0123456789ABCDEF".toByteArray(StandardCharsets.UTF_8)
        val full = ByteArrayOutputStream()
        AdbWireCodec.writePacket(full, AdbWireCodec.A_WRTE, 42, 7, payload)
        val bytes = full.toByteArray()
        val chunks = listOf<Any>(
            bytes.copyOfRange(0, 5),
            "TIMEOUT",
            bytes.copyOfRange(5, 24),
            "TIMEOUT",
            bytes.copyOfRange(24, 27),
            "TIMEOUT",
            bytes.copyOfRange(27, bytes.size),
        )
        val timeouts = mutableListOf<Int>()
        val reader = ResumablePacketReader(ChunkyInputStream(chunks))
        val pkt = reader.readUntil({ ms -> timeouts.add(ms) }, System.nanoTime() + 3_000_000_000L)
        assertEquals(AdbWireCodec.A_WRTE, pkt.command)
        assertEquals(42, pkt.arg0)
        assertEquals(7, pkt.arg1)
        assertTrue(pkt.data.contentEquals(payload))
        assertTrue("applyTimeout must be called on initial read and after each slice", timeouts.size >= 4)
    }

    @Test
    fun callServiceBlockingWaitsFullTimeoutMsBeyond1500msSlice() {
        val ss = bindLoopbackServer()
        val t = runDaemonServer(ss) { s ->
            val inp = s.getInputStream(); val out = s.getOutputStream()
            AdbWireCodec.readPacket(inp) // CNXN
            AdbWireCodec.writePacket(out, AdbWireCodec.A_CNXN, 0x01000001, 262144, "device::slowTest".toByteArray())
            val open = AdbWireCodec.readPacket(inp)!!
            assertEquals(AdbWireCodec.A_OPEN, open.command)
            Thread.sleep(1700L) // exceeds 1500ms inner slice cap, well under timeoutMs=2600
            AdbWireCodec.writePacket(out, AdbWireCodec.A_OKAY, 99, open.arg0, ByteArray(0))
            AdbWireCodec.writePacket(out, AdbWireCodec.A_WRTE, 99, open.arg0, "SLOW_OK".toByteArray())
            AdbWireCodec.writePacket(out, AdbWireCodec.A_CLSE, 99, open.arg0, ByteArray(0))
            try { AdbWireCodec.readPacket(inp) } catch (_: Throwable) {}
        }
        try {
            val session = LocalAdbClient(testKeyMaterial()).connectLegacy(ss.localPort)
            val r = session.callServiceBlocking("shell:echo SLOW_OK", timeoutMs = 2600L)
            session.close()
            assertEquals("must not abort at intermediate 1500ms slice timeout", false, r.timeout)
            assertTrue(r.cleanClose)
            assertEquals("SLOW_OK", r.text)
            assertTrue("elapsed must reflect the full server delay, got ${r.elapsedMs}", r.elapsedMs >= 1600L)
            t.join(3000)
        } finally {
            ss.close()
        }
    }

    @Test
    fun callServiceBlockingTimeoutStillBoundedByTimeoutMs() {
        val ss = bindLoopbackServer()
        runDaemonServer(ss) { s ->
            val inp = s.getInputStream(); val out = s.getOutputStream()
            AdbWireCodec.readPacket(inp)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_CNXN, 0x01000001, 262144, "device::never".toByteArray())
            AdbWireCodec.readPacket(inp) // A_OPEN
            Thread.sleep(1500L) // longer than client timeoutMs=400; client must give up at ~400ms
        }
        try {
            val session = LocalAdbClient(testKeyMaterial()).connectLegacy(ss.localPort)
            val r = session.callServiceBlocking("shell:sleep", timeoutMs = 400L)
            session.close()
            assertTrue(r.timeout)
            assertFalse(r.cleanClose)
            assertTrue("must not block beyond timeoutMs budget, elapsed=${r.elapsedMs}", r.elapsedMs in 300L..1200L)
        } finally {
            ss.close()
        }
    }

    @Test
    fun authorizeViaPkPromptFirstTokenTimeoutIsAtLeast1500ms() = runBlocking {
        val cloudPub = AdbKeyCodec.androidPubB64FromRsaPublicKey(
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public,
        )
        val ss = bindLoopbackServer()
        runDaemonServer(ss) { s ->
            val inp = s.getInputStream(); val out = s.getOutputStream()
            AdbWireCodec.readPacket(inp)
            Thread.sleep(650L) // > old 400ms initial soTimeout, < 1500ms new floor
            AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, 1, 0, ByteArray(20) { 3 })
            val sig = AdbWireCodec.readPacket(inp)!!
            assertEquals(AdbWireCodec.ADB_AUTH_SIGNATURE, sig.arg0)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, 1, 0, ByteArray(20) { 4 })
            val offer = AdbWireCodec.readPacket(inp)!!
            assertEquals(AdbWireCodec.ADB_AUTH_RSAPUBLICKEY, offer.arg0)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_CNXN, 0x01000001, 262144, "device::pkSlowToken".toByteArray())
            try { AdbWireCodec.readPacket(inp) } catch (_: Throwable) {}
        }
        try {
            assertTrue(LocalAdbClient.INITIAL_PK_TOKEN_TIMEOUT_MS >= 1500L)
            val ok = LocalAdbClient(testKeyMaterial()).authorizeViaPkPrompt(
                port = ss.localPort,
                pubB64ToOffer = cloudPub,
                timeoutMs = 5000L,
                pkAttempt = {},
            )
            assertTrue("650ms delayed first A_AUTH TOKEN must succeed with >=1500ms read timeout", ok)
        } finally {
            ss.close()
        }
    }

    @Test
    fun pkAttemptBusinessErrorsBackOffAndCancellationPropagates() = runBlocking {
        assertEquals(200L, LocalAdbClient.pkAttemptBackoffMs(0))
        assertEquals(400L, LocalAdbClient.pkAttemptBackoffMs(1))
        assertEquals(800L, LocalAdbClient.pkAttemptBackoffMs(2))
        assertEquals(1500L, LocalAdbClient.pkAttemptBackoffMs(5))

        val cloudPub = AdbKeyCodec.androidPubB64FromRsaPublicKey(
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public,
        )
        val ss = bindLoopbackServer()
        runDaemonServer(ss) { s ->
            val inp = s.getInputStream(); val out = s.getOutputStream()
            AdbWireCodec.readPacket(inp)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, 1, 0, ByteArray(20) { 1 })
            AdbWireCodec.readPacket(inp) // dummy sig
            AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, 1, 0, ByteArray(20) { 2 })
            AdbWireCodec.readPacket(inp) // pubkey offer
            Thread.sleep(1350L)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_CNXN, 0x01000001, 262144, "device::pkBiz".toByteArray())
            try { AdbWireCodec.readPacket(inp) } catch (_: Throwable) {}
        }
        try {
            val attempts = mutableListOf<Long>()
            val ok = LocalAdbClient(testKeyMaterial()).authorizeViaPkPrompt(
                port = ss.localPort,
                pubB64ToOffer = cloudPub,
                timeoutMs = 5000L,
                pkAttempt = {
                    attempts += System.currentTimeMillis()
                    if (attempts.size <= 3) throw UserServiceBusinessException("PK not arrived yet")
                },
            )
            assertTrue(ok)
            assertTrue("expected >=3 pk attempts, got ${attempts.size}", attempts.size >= 3)
            val d0 = attempts[1] - attempts[0]
            val d1 = attempts[2] - attempts[1]
            assertTrue("first business failure must back off beyond 200ms, was $d0", d0 >= 300L)
            assertTrue("second consecutive business failure must back off further, d0=$d0 d1=$d1", d1 > d0 || d1 >= 650L)
        } finally {
            ss.close()
        }

        // CancellationException from pkAttempt must propagate and close socket (not return false/loop).
        val ss2 = bindLoopbackServer()
        runDaemonServer(ss2) { s ->
            val inp = s.getInputStream(); val out = s.getOutputStream()
            AdbWireCodec.readPacket(inp)
            AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, 1, 0, ByteArray(20) { 5 })
            try {
                while (AdbWireCodec.readPacket(inp) != null) Unit
            } catch (_: Throwable) {}
        }
        try {
            val start = System.nanoTime()
            val r = runCatching {
                LocalAdbClient(testKeyMaterial()).authorizeViaPkPrompt(
                    port = ss2.localPort,
                    pubB64ToOffer = cloudPub,
                    timeoutMs = 3000L,
                    pkAttempt = { throw CancellationException("cancel test") },
                )
            }
            assertTrue(r.exceptionOrNull() is CancellationException)
            assertTrue(((System.nanoTime() - start) / 1_000_000L) < 1500L)
        } finally {
            ss2.close()
        }
    }
}
