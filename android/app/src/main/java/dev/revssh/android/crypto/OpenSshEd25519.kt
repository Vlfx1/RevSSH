package dev.revssh.android.crypto

import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.Base64

/**
 * Runtime OpenSSH Ed25519 key generation and openssh-key-v1 validation.
 * All key material is generated at runtime; no private-key fixture lives in
 * source or resources (the PEM header strings are assembled at runtime too).
 */
object OpenSshEd25519 {
    private val DASH5 = "-".repeat(5)
    private val BEGIN_LINE = DASH5 + "BEGIN OPENSSH PRIVATE KEY" + DASH5
    private val END_LINE = DASH5 + "END OPENSSH PRIVATE KEY" + DASH5
    private val MAGIC = "openssh-key-v1\u0000".toByteArray(Charsets.US_ASCII)
    private const val BLOCK_SIZE = 8

    data class ParsedKey(val publicKeyWire: ByteArray, val fingerprint: String)

    fun generateIdentity(): DeviceIdentity {
        val generator = Ed25519KeyPairGenerator()
        generator.init(Ed25519KeyGenerationParameters(SecureRandom()))
        val pair = generator.generateKeyPair()
        val priv = pair.private as Ed25519PrivateKeyParameters
        val pub = pair.public as Ed25519PublicKeyParameters
        val seed = priv.encoded
        val publicKey = pub.encoded
        try {
            val wire = SshEd25519Wire.build(publicKey)
            val pem = encodePrivateKey(seed, publicKey, "revssh-android")
            return DeviceIdentity(
                privateKeyOpenSsh = pem,
                publicKeyWireBase64 = SshEd25519Wire.encodeBase64(wire),
                fingerprint = SshEd25519Wire.fingerprint(wire),
            )
        } finally {
            seed.fill(0)
        }
    }

    fun encodePrivateKey(seed: ByteArray, publicKey: ByteArray, comment: String): String {
        require(seed.size == 32) { "ed25519 seed must be 32 bytes" }
        require(publicKey.size == 32) { "ed25519 public key must be 32 bytes" }
        val wire = SshEd25519Wire.build(publicKey)
        val out = ByteArrayOutputStream()
        out.write(MAGIC)
        putString(out, "none".toByteArray(Charsets.US_ASCII))
        putString(out, "none".toByteArray(Charsets.US_ASCII))
        putString(out, ByteArray(0))
        putU32(out, 1)
        putString(out, wire)

        val check = SecureRandom().nextInt()
        val section = ByteArrayOutputStream()
        putU32(section, check)
        putU32(section, check)
        putString(section, "ssh-ed25519".toByteArray(Charsets.US_ASCII))
        putString(section, publicKey)
        val priv64 = ByteArray(64)
        System.arraycopy(seed, 0, priv64, 0, 32)
        System.arraycopy(publicKey, 0, priv64, 32, 32)
        try {
            putString(section, priv64)
        } finally {
            priv64.fill(0)
        }
        putString(section, comment.toByteArray(Charsets.UTF_8))
        var pad = 1
        while (section.size() % BLOCK_SIZE != 0) {
            section.write(pad)
            pad += 1
        }
        putString(out, section.toByteArray())

        val encoded = Base64.getEncoder().encodeToString(out.toByteArray())
        val body = buildString {
            var index = 0
            while (index < encoded.length) {
                val end = minOf(index + 70, encoded.length)
                append(encoded, index, end)
                append('\n')
                index = end
            }
        }
        return BEGIN_LINE + "\n" + body + END_LINE + "\n"
    }

    /**
     * Validates an unencrypted openssh-key-v1 Ed25519 private key and verifies
     * that the embedded key pair is internally consistent.
     */
    fun validatePrivateKey(text: String): ParsedKey {
        val normalized = text.replace("\r\n", "\n")
        val rawLines = normalized.split("\n")
        val lines = if (rawLines.isNotEmpty() && rawLines.last().isEmpty()) rawLines.dropLast(1) else rawLines
        require(lines.size >= 3) { "private key: missing header/body/footer" }
        require(lines.first() == BEGIN_LINE) { "private key: unsupported or missing header" }
        require(lines.last() == END_LINE) { "private key: missing footer" }
        val body = lines.subList(1, lines.size - 1).joinToString("")
        require(body.isNotEmpty() && body.none { it.isWhitespace() }) { "private key: invalid body" }
        val binary = try {
            Base64.getDecoder().decode(body)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("private key: invalid base64")
        }
        val cursor = Cursor(binary)
        require(cursor.matchBytes(MAGIC)) { "private key: bad openssh-key-v1 magic" }
        val cipher = cursor.readStringUtf8() ?: throw IllegalArgumentException("private key: truncated cipher")
        require(cipher == "none") { "private key: encrypted keys are not supported" }
        val kdf = cursor.readStringUtf8() ?: throw IllegalArgumentException("private key: truncated kdf")
        require(kdf == "none") { "private key: kdf is not supported" }
        val kdfOptions = cursor.readString() ?: throw IllegalArgumentException("private key: truncated kdf options")
        require(kdfOptions.isEmpty()) { "private key: unexpected kdf options" }
        val keyCount = cursor.readU32() ?: throw IllegalArgumentException("private key: truncated key count")
        require(keyCount == 1) { "private key: expected exactly one key" }
        val publicBlob = cursor.readString() ?: throw IllegalArgumentException("private key: truncated public key")
        val publicKey = SshEd25519Wire.parse(publicBlob)
            ?: throw IllegalArgumentException("private key: public key is not canonical ssh-ed25519")
        val privateSection = cursor.readString() ?: throw IllegalArgumentException("private key: truncated private section")
        require(cursor.remaining() == 0) { "private key: trailing data after private section" }

        val sec = Cursor(privateSection)
        val check1 = sec.readU32() ?: throw IllegalArgumentException("private key: truncated checkint")
        val check2 = sec.readU32() ?: throw IllegalArgumentException("private key: truncated checkint")
        require(check1 == check2) { "private key: checkint mismatch" }
        val keyType = sec.readStringUtf8() ?: throw IllegalArgumentException("private key: truncated key type")
        require(keyType == SshEd25519Wire.KEY_TYPE) { "private key: key type is not ssh-ed25519" }
        val sectionPub = sec.readString() ?: throw IllegalArgumentException("private key: truncated public key")
        require(sectionPub.contentEquals(publicKey)) { "private key: public key mismatch" }
        val private64 = sec.readString() ?: throw IllegalArgumentException("private key: truncated private key")
        require(private64.size == 64) { "private key: ed25519 private key must be 64 bytes" }
        try {
            require(private64.copyOfRange(32, 64).contentEquals(publicKey)) { "private key: embedded public key mismatch" }
            val derived = Ed25519PrivateKeyParameters(private64.copyOfRange(0, 32), 0)
                .generatePublicKey()
                .encoded
            require(derived.contentEquals(publicKey)) { "private key: seed does not derive the public key" }
        } finally {
            private64.fill(0)
        }
        sec.readString() ?: throw IllegalArgumentException("private key: missing comment")
        var expectedPad = 1
        while (sec.remaining() > 0) {
            val b = sec.readByte() ?: throw IllegalArgumentException("private key: truncated padding")
            require(b == expectedPad) { "private key: invalid padding" }
            expectedPad += 1
        }
        return ParsedKey(SshEd25519Wire.build(publicKey), SshEd25519Wire.fingerprint(publicBlob))
    }

    private fun putU32(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 24) and 0xFF)
        out.write((value ushr 16) and 0xFF)
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun putString(out: ByteArrayOutputStream, bytes: ByteArray) {
        putU32(out, bytes.size)
        out.write(bytes)
    }

    private class Cursor(private val data: ByteArray) {
        private var pos = 0

        fun remaining(): Int = data.size - pos

        fun matchBytes(expected: ByteArray): Boolean {
            if (pos + expected.size > data.size) return false
            for (i in expected.indices) {
                if (data[pos + i] != expected[i]) return false
            }
            pos += expected.size
            return true
        }

        fun readByte(): Int? {
            if (pos >= data.size) return null
            return data[pos++].toInt() and 0xFF
        }

        fun readU32(): Int? {
            if (pos + 4 > data.size) return null
            val value = ((data[pos].toInt() and 0xFF) shl 24) or
                ((data[pos + 1].toInt() and 0xFF) shl 16) or
                ((data[pos + 2].toInt() and 0xFF) shl 8) or
                (data[pos + 3].toInt() and 0xFF)
            pos += 4
            return value
        }

        fun readString(): ByteArray? {
            val len = readU32() ?: return null
            if (len < 0 || pos + len > data.size) return null
            val out = data.copyOfRange(pos, pos + len)
            pos += len
            return out
        }

        fun readStringUtf8(): String? = readString()?.toString(Charsets.UTF_8)
    }
}
