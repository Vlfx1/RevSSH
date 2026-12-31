package dev.revssh.android.shizuku

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.PublicKey
import java.util.Base64

/**
 * Pure-JVM AOSP Android RSA public key (mincrypt "adb_keys" line) codec.
 *
 * Binary layout (524 bytes, little-endian):
 *   u32 modulus_size_words = 64 (RSA-2048 -> 2048/32 = 64 words)
 *   u32 n0inv = -n^-1 mod 2^32
 *   256 bytes LE modulus n
 *   256 bytes LE R^2 mod n (R = 2^2048)
 *   u32 exponent e
 * Base64 of the 524 bytes is exactly 700 canonical characters (trailing '=').
 */
object AdbKeyCodec {
    const val ANDROID_RSA_BLOB_BYTES = 524
    const val RSA_MODULUS_SIZE_WORDS = 64
    const val RSA_MODULUS_BYTES = 256
    const val EXPECTED_B64_LEN = 700

    private val HEX = "0123456789ABCDEF"

    fun androidPubB64FromRsaPublicKey(publicKey: PublicKey): String {
        val rsa = publicKey as? java.security.interfaces.RSAPublicKey
            ?: throw IllegalArgumentException("local ADB key must be RSA")
        val n = rsa.modulus
        val e = rsa.publicExponent
        require(n.bitLength() == 2048) { "local ADB RSA key must be 2048-bit" }
        require(e.bitLength() in 2..32) { "unexpected RSA public exponent" }

        val two32 = BigInteger.ONE.shiftLeft(32)
        val nLow = n.and(BigInteger.valueOf(0xFFFFFFFFL))
        val n0inv = BigInteger.ONE.shiftLeft(32).subtract(nLow.modInverse(two32)).and(BigInteger.valueOf(0xFFFFFFFFL))
        val r2 = BigInteger.ONE.shiftLeft(4096).mod(n)

        val buf = ByteBuffer.allocate(ANDROID_RSA_BLOB_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(RSA_MODULUS_SIZE_WORDS)
        buf.putInt(n0inv.toInt())
        buf.put(littleEndianFixed(n, RSA_MODULUS_BYTES))
        buf.put(littleEndianFixed(r2, RSA_MODULUS_BYTES))
        buf.putInt(e.toInt())
        return Base64.getEncoder().encodeToString(buf.array())
    }

    private fun littleEndianFixed(value: BigInteger, size: Int): ByteArray {
        val be = value.toByteArray()
        val start = if (be.size == size + 1) 1 else 0
        val copy = minOf(size, be.size - start)
        val out = ByteArray(size)
        for (i in 0 until copy) {
            out[i] = be[be.size - 1 - i]
        }
        return out
    }

    /**
     * Validates exact single-line base64 Android RSA key token for /data/misc/adb/adb_keys.
     * Trims only outer whitespace; rejects armor, multi-token lines, internal whitespace,
     * non-canonical base64, wrong decoded length or modulus_size_words != 64.
     * Throws IllegalArgumentException on any invalid input (fail-closed).
     */
    fun validateAdbPubB64Strict(raw: String): String {
        require(raw.isNotEmpty()) { "ADB public key is empty" }
        val token = raw.trim()
        require(token.isNotEmpty()) { "ADB public key is blank" }
        if (token.length != EXPECTED_B64_LEN) {
            throw IllegalArgumentException("ADB RSA public key base64 length must be $EXPECTED_B64_LEN, got ${token.length}")
        }
        for (ch in token) {
            if (ch.isWhitespace() || ch.isISOControl()) {
                throw IllegalArgumentException("ADB public key contains whitespace/control characters")
            }
        }
        if (!token.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '+' || it == '/' || it == '=' }) {
            throw IllegalArgumentException("ADB public key is not standard base64")
        }
        val decoded = try {
            Base64.getDecoder().decode(token)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("ADB public key base64 decode failed")
        }
        if (decoded.size != ANDROID_RSA_BLOB_BYTES) {
            throw IllegalArgumentException("ADB RSA binary length must be $ANDROID_RSA_BLOB_BYTES bytes")
        }
        val words = ByteBuffer.wrap(decoded).order(ByteOrder.LITTLE_ENDIAN).int
        if (words != RSA_MODULUS_SIZE_WORDS) {
            throw IllegalArgumentException("ADB RSA modulus_size_words must be $RSA_MODULUS_SIZE_WORDS")
        }
        if (Base64.getEncoder().encodeToString(decoded) != token) {
            throw IllegalArgumentException("ADB public key base64 is not canonical")
        }
        val exponent = ByteBuffer.wrap(decoded).order(ByteOrder.LITTLE_ENDIAN).getInt(ANDROID_RSA_BLOB_BYTES - 4)
        require(exponent > 1) { "ADB RSA exponent invalid" }
        return token
    }

    /** Uppercase colon-separated MD5 fingerprint matching AdbDebuggingManager.getFingerprints / PairDevice.guid. */
    fun md5FingerprintHex(rawToken: String): String {
        val firstToken = rawToken.trim().split(Regex("\\s+")).firstOrNull().orEmpty()
        require(firstToken.isNotEmpty()) { "empty key token for fingerprint" }
        val digest = MessageDigest.getInstance("MD5").digest(Base64.getDecoder().decode(firstToken))
        val sb = StringBuilder(digest.size * 3 - 1)
        for (i in digest.indices) {
            sb.append(HEX[(digest[i].toInt() ushr 4) and 0xF])
            sb.append(HEX[digest[i].toInt() and 0xF])
            if (i < digest.size - 1) sb.append(':')
        }
        return sb.toString()
    }
}
