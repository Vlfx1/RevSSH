package dev.revssh.android.crypto

import java.security.MessageDigest
import java.util.Base64

/**
 * Canonical OpenSSH ssh-ed25519 wire blob helpers (51 bytes: uint32 len +
 * "ssh-ed25519" + uint32 32 + 32-byte public key). The fingerprint format
 * matches `ssh-keygen -lf`: "SHA256:" + unpadded standard base64 of SHA-256(blob).
 */
object SshEd25519Wire {
    const val KEY_TYPE = "ssh-ed25519"
    const val WIRE_LEN = 51
    const val PUBLIC_KEY_LEN = 32

    fun build(publicKey32: ByteArray): ByteArray {
        require(publicKey32.size == PUBLIC_KEY_LEN) { "ed25519 public key must be 32 bytes" }
        val type = KEY_TYPE.toByteArray(Charsets.US_ASCII)
        val out = ByteArray(4 + type.size + 4 + PUBLIC_KEY_LEN)
        putU32(out, 0, type.size)
        System.arraycopy(type, 0, out, 4, type.size)
        putU32(out, 4 + type.size, PUBLIC_KEY_LEN)
        System.arraycopy(publicKey32, 0, out, 4 + type.size + 4, PUBLIC_KEY_LEN)
        return out
    }

    /** Returns a copy of the 32-byte public key, or null when the blob is not canonical. */
    fun parse(blob: ByteArray): ByteArray? {
        if (blob.size != WIRE_LEN) return null
        var pos = 0
        val typeLen = readU32(blob, pos)
        pos += 4
        if (typeLen < 0 || pos + typeLen > blob.size) return null
        val type = String(blob, pos, typeLen, Charsets.US_ASCII)
        pos += typeLen
        if (type != KEY_TYPE) return null
        if (pos + 4 > blob.size) return null
        val keyLen = readU32(blob, pos)
        pos += 4
        if (keyLen != PUBLIC_KEY_LEN || pos + keyLen != blob.size) return null
        return blob.copyOfRange(pos, pos + keyLen)
    }

    fun encodeBase64(blob: ByteArray): String = Base64.getEncoder().encodeToString(blob)

    fun decodeBase64Strict(text: String): ByteArray? {
        if (text.isEmpty() || text.any { it.isWhitespace() }) return null
        val decoded = try {
            Base64.getDecoder().decode(text)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (Base64.getEncoder().encodeToString(decoded) != text) return null
        return decoded
    }

    fun fingerprint(blob: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(blob)
        return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest)
    }

    private fun putU32(out: ByteArray, offset: Int, value: Int) {
        out[offset] = ((value ushr 24) and 0xFF).toByte()
        out[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        out[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        out[offset + 3] = (value and 0xFF).toByte()
    }

    private fun readU32(blob: ByteArray, offset: Int): Int {
        if (offset < 0 || offset + 4 > blob.size) return -1
        return ((blob[offset].toInt() and 0xFF) shl 24) or
            ((blob[offset + 1].toInt() and 0xFF) shl 16) or
            ((blob[offset + 2].toInt() and 0xFF) shl 8) or
            (blob[offset + 3].toInt() and 0xFF)
    }
}
