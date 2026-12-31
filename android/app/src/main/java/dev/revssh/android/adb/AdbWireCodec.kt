package dev.revssh.android.adb

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.crypto.Cipher
import java.security.PrivateKey

data class AdbPacket(
    val command: Int,
    val arg0: Int,
    val arg1: Int,
    val data: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is AdbPacket) return false
        return command == other.command && arg0 == other.arg0 && arg1 == other.arg1 && data.contentEquals(other.data)
    }

    override fun hashCode(): Int = 31 * (31 * (31 * command.hashCode() + arg0.hashCode()) + arg1.hashCode()) + data.contentHashCode()
}

data class AdbHeader(val command: Int, val arg0: Int, val arg1: Int, val length: Int)

/** Pure-JVM ADB wire framing and BoringSSL-compatible A_AUTH signature. */
object AdbWireCodec {
    const val HEADER_LEN = 24
    const val MAX_PAYLOAD = 16 * 1024 * 1024
    const val A_VERSION = 0x01000001
    const val A_STLS_VERSION = 0x01000000
    const val MAX_DATA = 262144

    const val A_CNXN: Int = 0x4e584e43 // "CNXN"
    const val A_AUTH: Int = 0x48545541 // "AUTH"
    const val A_OPEN: Int = 0x4e45504f // "OPEN"
    const val A_OKAY: Int = 0x59414b4f // "OKAY"
    const val A_CLSE: Int = 0x45534c43 // "CLSE"
    const val A_WRTE: Int = 0x45545257 // "WRTE"
    const val A_STLS: Int = 0x534c5453 // "STLS"

    const val ADB_AUTH_TOKEN = 1
    const val ADB_AUTH_SIGNATURE = 2
    const val ADB_AUTH_RSAPUBLICKEY = 3

    // BoringSSL RSA_sign(NID_sha1) prepends SHA-1 DigestInfo to the raw 20-byte digest token.
    private val SHA1_DIGEST_INFO = byteArrayOf(
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14,
    )

    fun writePacket(out: OutputStream, command: Int, arg0: Int, arg1: Int, payload: ByteArray) {
        var checksum = 0
        for (b in payload) checksum += (b.toInt() and 0xFF)
        val header = ByteBuffer.allocate(HEADER_LEN).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(command)
            .putInt(arg0)
            .putInt(arg1)
            .putInt(payload.size)
            .putInt(checksum)
            .putInt(command.inv())
            .array()
        synchronized(out) {
            out.write(header)
            out.write(payload)
            out.flush()
        }
    }

    fun parseHeader(header: ByteArray): AdbHeader {
        require(header.size >= HEADER_LEN) { "header must be 24 bytes" }
        val bb = ByteBuffer.wrap(header, 0, HEADER_LEN).order(ByteOrder.LITTLE_ENDIAN)
        val command = bb.getInt(0)
        val arg0 = bb.getInt(4)
        val arg1 = bb.getInt(8)
        val len = bb.getInt(12)
        val magic = bb.getInt(20)
        if (magic != command.inv()) {
            throw IOException("bad ADB magic for command ${Integer.toHexString(command)}")
        }
        if (len < 0 || len > MAX_PAYLOAD) {
            throw IOException("invalid ADB payload length $len")
        }
        return AdbHeader(command, arg0, arg1, len)
    }

    @Throws(IOException::class)
    fun readPacket(input: InputStream): AdbPacket? {
        val header = ByteArray(HEADER_LEN)
        var first = true
        var off = 0
        while (off < HEADER_LEN) {
            val n = input.read(header, off, HEADER_LEN - off)
            if (n < 0) {
                if (first) return null
                throw EOFException("unexpected EOF in ADB header after $off bytes")
            }
            first = false
            off += n
        }
        val hdr = parseHeader(header)
        val payload = ByteArray(hdr.length)
        var poff = 0
        while (poff < hdr.length) {
            val n = input.read(payload, poff, hdr.length - poff)
            if (n < 0) throw EOFException("unexpected EOF in ADB payload")
            poff += n
        }
        return AdbPacket(hdr.command, hdr.arg0, hdr.arg1, payload)
    }

    /**
     * Signs the 20-byte A_AUTH token exactly as adbd's BoringSSL RSA_sign(NID_sha1, token, 20):
     * PKCS#1 v1.5 private-key operation over (DigestInfo-SHA1 || raw 20-byte token).
     * Never hashes the token a second time (i.e. never SHA1withRSA on the raw token).
     */
    @Throws(Exception::class)
    fun signAuthToken(privateKey: PrivateKey, token: ByteArray): ByteArray {
        require(token.size == 20) { "A_AUTH token must be 20 bytes, got ${token.size}" }
        val msg = ByteArray(SHA1_DIGEST_INFO.size + token.size)
        System.arraycopy(SHA1_DIGEST_INFO, 0, msg, 0, SHA1_DIGEST_INFO.size)
        System.arraycopy(token, 0, msg, SHA1_DIGEST_INFO.size, token.size)
        val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        cipher.init(Cipher.ENCRYPT_MODE, privateKey)
        return cipher.doFinal(msg)
    }

    fun baosToString(baos: ByteArrayOutputStream, maxChars: Int = 65536): String {
        val s = baos.toString(Charsets.UTF_8.name())
        return if (s.length > maxChars) s.substring(0, maxChars) else s
    }
}

/**
 * Stateful ADB packet reader that preserves partial header/payload byte offsets across
 * SocketTimeoutException slices so a caller can keep reading up to its real deadline
 * instead of aborting early on an intermediate socket read timeout.
 */
class ResumablePacketReader(private val input: InputStream) {
    private val header = ByteArray(AdbWireCodec.HEADER_LEN)
    private var headerPos = 0
    private var body: ByteArray? = null
    private var bodyPos = 0

    /**
     * Returns next full AdbPacket (never null); throws EOFException on clean/mid-frame EOF, or
     * SocketTimeoutException once deadlineNs is reached without a full packet.
     */
    @Throws(IOException::class)
    fun readUntil(applyTimeoutMs: (Int) -> Unit, deadlineNs: Long): AdbPacket {
        while (true) {
            if (headerPos < AdbWireCodec.HEADER_LEN) {
                val n = readSlice(header, headerPos, AdbWireCodec.HEADER_LEN - headerPos, applyTimeoutMs, deadlineNs)
                headerPos += n
                continue
            }
            val hdr = AdbWireCodec.parseHeader(header)
            val target = body ?: ByteArray(hdr.length).also { body = it }
            while (bodyPos < target.size) {
                val n = readSlice(target, bodyPos, target.size - bodyPos, applyTimeoutMs, deadlineNs)
                bodyPos += n
            }
            val pkt = AdbPacket(hdr.command, hdr.arg0, hdr.arg1, target)
            headerPos = 0
            body = null
            bodyPos = 0
            return pkt
        }
    }

    private fun readSlice(
        buf: ByteArray,
        offset: Int,
        len: Int,
        applyTimeoutMs: (Int) -> Unit,
        deadlineNs: Long,
    ): Int {
        if (len == 0) return 0
        while (true) {
            val remainMs = ((deadlineNs - System.nanoTime()) / 1_000_000L)
            if (remainMs <= 0L) throw SocketTimeoutException("deadline reached")
            applyTimeoutMs(remainMs.coerceIn(1L, 1500L).toInt())
            try {
                val n = input.read(buf, offset, len)
                if (n < 0) throw EOFException("unexpected EOF in ADB stream")
                return n
            } catch (_: SocketTimeoutException) {
                // Retry in slice loop only if deadline not yet reached (checked at loop top).
                continue
            }
        }
    }
}
