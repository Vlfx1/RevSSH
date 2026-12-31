package dev.revssh.android.tunnel

import dev.revssh.android.config.KnownHostsValidator
import dev.revssh.android.crypto.SshEd25519Wire
import net.schmizz.sshj.transport.verification.HostKeyVerifier
import java.security.MessageDigest
import java.security.PublicKey
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger

/** Pure helpers for canonical 51-byte ssh-ed25519 wire blobs and 68-char base64. */
object Ed25519KeyWire {
    private val ED25519_SPKI_PREFIX = byteArrayOf(
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    )

    /** Extracts canonical 51-byte wire from an Ed25519 X.509 SPKI key; null for RSA/non-Ed25519. */
    fun wire51Of(key: PublicKey?): ByteArray? {
        if (key == null) return null
        val spki = try {
            key.encoded
        } catch (_: Throwable) {
            null
        } ?: return null
        if (spki.size != 44) return null
        val prefix = spki.copyOfRange(0, 12)
        if (!prefix.contentEquals(ED25519_SPKI_PREFIX)) return null
        return SshEd25519Wire.build(spki.copyOfRange(12, 44))
    }

    fun canonicalB64FromWire(wire51: ByteArray): String {
        require(SshEd25519Wire.parse(wire51) != null) { "wire must be canonical 51-byte ssh-ed25519 blob" }
        val b64 = Base64.getEncoder().encodeToString(wire51)
        require(isCanonical68Base64(b64)) { "unexpected non-canonical 68-char encoding" }
        return b64
    }

    fun isCanonical68Base64(b64: String): Boolean {
        if (b64.length != 68) return false
        for (ch in b64) {
            val ok = ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' || ch == '+' || ch == '/'
            if (!ok) return false
        }
        val decoded = try {
            Base64.getDecoder().decode(b64)
        } catch (_: IllegalArgumentException) {
            return false
        }
        if (SshEd25519Wire.parse(decoded) == null) return false
        return Base64.getEncoder().encodeToString(decoded) == b64
    }

    /** Uppercase colon MD5 or SHA256 fingerprint helper kept pure-JVM via SshEd25519Wire. */
    fun fingerprintSha256(wire51: ByteArray): String = SshEd25519Wire.fingerprint(wire51)
}

/**
 * Pinned Ed25519 host key verifier comparing the exact 51-byte SSH wire blob in
 * constant time via MessageDigest.isEqual. No TrustAll/promiscuous fallback.
 */
class PinnedEd25519HostKeyVerifier(expectedWire51: ByteArray) : HostKeyVerifier {
    private val expectedWire: ByteArray = expectedWire51.copyOf().also {
        require(SshEd25519Wire.parse(it) != null) { "expected host key must be 51-byte ssh-ed25519 wire" }
    }

    val verifyCalls = AtomicInteger(0)

    @Volatile
    var lastRejected: Boolean = false
        private set

    override fun verify(hostname: String?, port: Int, key: PublicKey?): Boolean {
        val actual = try {
            Ed25519KeyWire.wire51Of(key)
        } catch (_: RuntimeException) {
            null
        }
        val candidate = actual ?: ByteArray(SshEd25519Wire.WIRE_LEN)
        val matches = MessageDigest.isEqual(expectedWire, candidate) && actual != null
        verifyCalls.incrementAndGet()
        lastRejected = !matches
        return matches
    }

    override fun findExistingAlgorithms(hostname: String?, port: Int): List<String> =
        listOf(SshEd25519Wire.KEY_TYPE)

    companion object {
        fun fromKnownHostsLine(knownHosts: String): PinnedEd25519HostKeyVerifier {
            val wire = KnownHostsValidator.extractWire(knownHosts)
                ?: throw IllegalArgumentException("known_hosts has no canonical ssh-ed25519 wire entry")
            return PinnedEd25519HostKeyVerifier(wire)
        }
    }
}
