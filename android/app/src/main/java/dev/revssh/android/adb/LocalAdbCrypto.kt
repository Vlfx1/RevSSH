package dev.revssh.android.adb

import dev.revssh.android.crypto.EnvelopeStore
import dev.revssh.android.crypto.KeystoreCrypto
import dev.revssh.android.shizuku.AdbKeyCodec
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/** Pure-JVM AOSP-style self-signed X509 certificate builder (zero bcpkix dependency). */
object AospX509Cert {
    fun buildSelfSigned(keyPair: KeyPair): X509Certificate {
        val name = seq(
            rdn(oid(2, 5, 4, 6), printable("US")),
            rdn(oid(2, 5, 4, 10), printable("Android")),
            rdn(oid(2, 5, 4, 3), printable("Adb")),
        )
        val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
        val now = System.currentTimeMillis()
        val validity = seq(
            tlv(0x17, fmt.format(Date(now - 86_400_000L)).toByteArray(StandardCharsets.US_ASCII)),
            tlv(0x17, fmt.format(Date(now + 315_360_000_000L)).toByteArray(StandardCharsets.US_ASCII)),
        )
        val sigAlg = seq(oid(1, 2, 840, 113549, 1, 1, 11), tlv(0x05, ByteArray(0)))
        val bcExt = seq(
            oid(2, 5, 29, 19),
            tlv(0x01, byteArrayOf(0xFF.toByte())),
            tlv(0x04, seq(tlv(0x01, byteArrayOf(0xFF.toByte())))),
        )
        val kuExt = seq(
            oid(2, 5, 29, 15),
            tlv(0x01, byteArrayOf(0xFF.toByte())),
            tlv(0x04, tlv(0x03, byteArrayOf(1, 0x86.toByte()))),
        )
        val extensions = tlv(0xA3, seq(bcExt, kuExt))
        val version = tlv(0xA0, tlv(0x02, byteArrayOf(2)))
        val tbs = seq(
            version,
            tlv(0x02, byteArrayOf(1)),
            sigAlg,
            name,
            validity,
            name,
            keyPair.public.encoded,
            extensions,
        )
        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(keyPair.private)
        signer.update(tbs)
        val sig = signer.sign()
        val der = seq(tbs, sigAlg, tlv(0x03, concat(byteArrayOf(0), sig)))
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    private fun derLen(len: Int): ByteArray {
        if (len < 128) return byteArrayOf(len.toByte())
        val tmp = ByteArray(4)
        var n = len
        var cnt = 0
        while (n > 0) {
            tmp[cnt++] = (n and 0xFF).toByte()
            n = n ushr 8
        }
        val out = ByteArray(1 + cnt)
        out[0] = (0x80 or cnt).toByte()
        for (i in 0 until cnt) out[1 + i] = tmp[cnt - 1 - i]
        return out
    }

    private fun tlv(tag: Int, content: ByteArray): ByteArray {
        val l = derLen(content.size)
        val out = ByteArrayOutputStream()
        out.write(tag)
        out.write(l, 0, l.size)
        out.write(content, 0, content.size)
        return out.toByteArray()
    }

    private fun seq(vararg parts: ByteArray): ByteArray = tlv(0x30, concat(*parts))
    private fun concat(vararg parts: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        for (p in parts) out.write(p, 0, p.size)
        return out.toByteArray()
    }

    private fun printable(s: String): ByteArray = tlv(0x13, s.toByteArray(StandardCharsets.US_ASCII))

    private fun oid(vararg p: Int): ByteArray {
        require(p.size >= 2) { "OID needs at least 2 arcs" }
        val body = ByteArrayOutputStream()
        body.write(p[0] * 40 + p[1])
        for (i in 2 until p.size) {
            var v = p[i]
            if (v < 128) {
                body.write(v)
            } else {
                val stack = IntArray(5)
                var c = 0
                while (v > 0) {
                    stack[c++] = (v and 0x7F) or 0x80
                    v = v ushr 7
                }
                for (j in c - 1 downTo 0) {
                    body.write(if (j == 0) stack[j] and 0x7F else stack[j])
                }
            }
        }
        return tlv(0x06, body.toByteArray())
    }

    private fun rdn(oidTlv: ByteArray, valTlv: ByteArray): ByteArray = tlv(0x31, seq(oidTlv, valTlv))
}

/** RSA-2048 key material for local loopback ADB authentication. */
data class LocalAdbKeyMaterial(
    val privateKey: PrivateKey,
    val publicKey: PublicKey,
    val pubB64: String,
    val cert: X509Certificate,
)

/**
 * Persists the app's local ADB RSA-2048 private key ONLY inside a Keystore-encrypted
 * envelope in noBackupFilesDir. Public cert/pubkey derive deterministically.
 */
class LocalAdbKeyStore(
    private val crypto: KeystoreCrypto,
    private val store: EnvelopeStore,
) {
    @Volatile
    private var cached: LocalAdbKeyMaterial? = null

    @Synchronized
    fun getOrCreate(): LocalAdbKeyMaterial {
        cached?.let { return it }
        val loaded = loadExisting()
        if (loaded != null) {
            cached = loaded
            return loaded
        }
        val generated = generateNew()
        val plain = encodePayload(generated.privateKey.encoded, generated.publicKey.encoded)
        try {
            val encrypted = crypto.encrypt(plain, AAD)
            store.writeAtomic(encrypted)
        } finally {
            plain.fill(0)
        }
        cached = generated
        return generated
    }

    private fun loadExisting(): LocalAdbKeyMaterial? {
        val blob = try {
            store.read()
        } catch (_: Exception) {
            null
        } ?: return null
        return try {
            val plain = crypto.decrypt(blob, AAD)
            try {
                decodeMaterial(plain)
            } finally {
                plain.fill(0)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun decodeMaterial(plain: ByteArray): LocalAdbKeyMaterial {
        require(plain.size >= 8) { "local ADB key envelope too short" }
        val buf = ByteBuffer.wrap(plain)
        val privLen = buf.int
        val pubLen = buf.int
        require(privLen > 0 && pubLen > 0 && privLen + pubLen == plain.size - 8) { "bad key envelope lengths" }
        val privBytes = ByteArray(privLen)
        buf.get(privBytes)
        val pubBytes = ByteArray(pubLen)
        buf.get(pubBytes)
        val keyFactory = KeyFactory.getInstance("RSA")
        try {
            val priv = keyFactory.generatePrivate(PKCS8EncodedKeySpec(privBytes))
            val pub = keyFactory.generatePublic(X509EncodedKeySpec(pubBytes))
            val pubB64 = AdbKeyCodec.androidPubB64FromRsaPublicKey(pub)
            val cert = AospX509Cert.buildSelfSigned(KeyPair(pub, priv))
            return LocalAdbKeyMaterial(priv, pub, pubB64, cert)
        } finally {
            privBytes.fill(0)
        }
    }

    private fun generateNew(): LocalAdbKeyMaterial {
        val gen = KeyPairGenerator.getInstance("RSA")
        gen.initialize(2048, SecureRandom())
        val kp = gen.generateKeyPair()
        val pubB64 = AdbKeyCodec.androidPubB64FromRsaPublicKey(kp.public)
        val cert = AospX509Cert.buildSelfSigned(kp)
        return LocalAdbKeyMaterial(kp.private, kp.public, pubB64, cert)
    }

    private fun encodePayload(priv: ByteArray, pub: ByteArray): ByteArray {
        val buf = ByteBuffer.allocate(8 + priv.size + pub.size)
        buf.putInt(priv.size).putInt(pub.size).put(priv).put(pub)
        return buf.array()
    }

    companion object {
        private val AAD = "revssh.android.local.adb.rsa.v1".toByteArray(StandardCharsets.UTF_8)
    }
}
