package dev.revssh.android.adb

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import kotlinx.coroutines.CancellationException

class LocalAdbAuthException(message: String, cause: Throwable? = null) : IOException(message, cause)

/** Seam for raw TCP socket creation so socket lifecycle can be asserted in JVM tests. */
fun interface RawSocketOpener {
    fun open(port: Int, connectTimeoutMs: Int, soTimeoutMs: Int): Socket
}

/** Seam wrapping an already-connected raw socket into an SSLSocket. */
fun interface StlsSocketWrapper {
    fun wrap(raw: Socket, host: String, port: Int): SSLSocket
}

/**
 * Pure-JVM local loopback ADB client (legacy A_AUTH RSA and A_STLS TLSv1.3).
 * Hard-bound to literal 127.0.0.1 (never resolves any hostname or external address).
 */
open class LocalAdbClient(
    private val keys: LocalAdbKeyMaterial,
    private val rawSocketOpener: RawSocketOpener = RawSocketOpener { p, c, s -> defaultOpenRawSocket(p, c, s) },
    private val stlsSocketWrapper: StlsSocketWrapper = StlsSocketWrapper { raw, _, port ->
        // autoClose MUST be true so closing the SSLSocket closes underlying raw TCP socket.
        buildSslContext(keys.privateKey, keys.cert).socketFactory
            .createSocket(raw, LOOPBACK_IP, port, true) as SSLSocket
    },
) {
    private val loopbackAddress: InetAddress = InetAddress.getByName(LOOPBACK_IP)

    @Throws(IOException::class)
    open fun connectLegacy(
        port: Int,
        allowOwnKeyOffer: Boolean = false,
        connectTimeoutMs: Int = 2500,
        handshakeTimeoutMs: Int = 5000,
    ): LocalAdbSession {
        val sock = rawSocketOpener.open(port, connectTimeoutMs, handshakeTimeoutMs)
        try {
            val out = sock.getOutputStream()
            val input = sock.getInputStream()
            AdbWireCodec.writePacket(
                out, AdbWireCodec.A_CNXN, AdbWireCodec.A_VERSION, AdbWireCodec.MAX_DATA,
                "host::features=".toByteArray(StandardCharsets.UTF_8),
            )
            var signatureSent = false
            var keyOffered = false
            repeat(MAX_AUTH_STEPS) {
                val p = AdbWireCodec.readPacket(input) ?: throw EOFException("EOF during legacy A_AUTH")
                if (p.command == AdbWireCodec.A_CNXN) {
                    sock.soTimeout = 5000
                    return LocalAdbSession(sock, String(p.data, StandardCharsets.UTF_8))
                }
                if (p.command == AdbWireCodec.A_AUTH && p.arg0 == AdbWireCodec.ADB_AUTH_TOKEN) {
                    if (p.data.size != 20) throw LocalAdbAuthException("invalid A_AUTH token length ${p.data.size}")
                    if (!signatureSent) {
                        val sig = AdbWireCodec.signAuthToken(keys.privateKey, p.data)
                        AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, AdbWireCodec.ADB_AUTH_SIGNATURE, 0, sig)
                        signatureSent = true
                    } else if (allowOwnKeyOffer && !keyOffered) {
                        writePublicKeyOffer(out, keys.pubB64, "revssh-local")
                        keyOffered = true
                    } else {
                        throw LocalAdbAuthException("legacy ADB key signature not accepted by adbd")
                    }
                } else {
                    throw LocalAdbAuthException("unexpected packet ${Integer.toHexString(p.command)} during legacy auth")
                }
            }
            throw LocalAdbAuthException("legacy auth did not reach CNXN within step budget")
        } catch (t: Throwable) {
            runCatching { sock.close() }
            throw t
        }
    }

    /**
     * Drives deterministic 'PK' prompt for pubB64ToOffer even when our own RSA key is
     * already authorized: sends an intentionally invalid signature first so adbd asks
     * again, then offers RSAPUBLICKEY(pubB64ToOffer) and polls pkAttempt until A_CNXN.
     * Always closes the socket before returning; returns true iff adbd reached A_CNXN.
     */
    suspend fun authorizeViaPkPrompt(
        port: Int,
        pubB64ToOffer: String,
        comment: String = "revssh-android",
        timeoutMs: Long = 6000L,
        pkAttempt: suspend () -> Unit,
    ): Boolean {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000L
        // First token read timeout must be >=1500ms (adbd PK broadcast + frame enqueue can exceed 400ms).
        val sock = rawSocketOpener.open(port, 2500, INITIAL_PK_TOKEN_TIMEOUT_MS.toInt())
        try {
            val out = sock.getOutputStream()
            val input = sock.getInputStream()
            AdbWireCodec.writePacket(
                out, AdbWireCodec.A_CNXN, AdbWireCodec.A_VERSION, AdbWireCodec.MAX_DATA,
                "host::features=".toByteArray(StandardCharsets.UTF_8),
            )
            // Step 1: obtain first A_AUTH TOKEN (or immediate CNXN) with relaxed read timeout.
            var gotToken = false
            try {
                sock.soTimeout = INITIAL_PK_TOKEN_TIMEOUT_MS.toInt()
                repeat(6) {
                    if (gotToken) return@repeat
                    val p = AdbWireCodec.readPacket(input) ?: return false
                    if (p.command == AdbWireCodec.A_CNXN) return true
                    if (p.command == AdbWireCodec.A_AUTH && p.arg0 == AdbWireCodec.ADB_AUTH_TOKEN) {
                        gotToken = true
                    }
                }
            } catch (_: SocketTimeoutException) {
                return false
            }
            if (!gotToken) return false

            // Step 2: send guaranteed-invalid signature to force a fresh A_AUTH request.
            val dummySig = ByteArray(256) { 0x5A }
            AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, AdbWireCodec.ADB_AUTH_SIGNATURE, 0, dummySig)

            var keyOffered = false
            var lastAttemptMs = Long.MIN_VALUE
            var consecutivePkFailures = 0
            var pkIntervalMs = PK_ATTEMPT_BASE_INTERVAL_MS
            while (System.nanoTime() < deadline) {
                sock.soTimeout = 200
                try {
                    val p = AdbWireCodec.readPacket(input)
                    if (p == null) return false
                    if (p.command == AdbWireCodec.A_CNXN) return true
                    if (p.command == AdbWireCodec.A_CLSE) return false
                    if (p.command == AdbWireCodec.A_AUTH && p.arg0 == AdbWireCodec.ADB_AUTH_TOKEN && !keyOffered) {
                        writePublicKeyOffer(out, pubB64ToOffer, comment)
                        keyOffered = true
                    }
                } catch (_: SocketTimeoutException) {
                    // Read timeout slice is expected while waiting for user/allowDebugging.
                } catch (_: EOFException) {
                    return false
                }

                val now = System.currentTimeMillis()
                if (lastAttemptMs == Long.MIN_VALUE || now - lastAttemptMs >= pkIntervalMs) {
                    lastAttemptMs = now
                    try {
                        pkAttempt()
                        consecutivePkFailures = 0
                        pkIntervalMs = PK_ATTEMPT_BASE_INTERVAL_MS
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        // Back off on transient business errors (e.g. 'PK' not dispatched yet).
                        consecutivePkFailures++
                        pkIntervalMs = pkAttemptBackoffMs(consecutivePkFailures)
                    }
                }
            }
            return false
        } catch (e: CancellationException) {
            throw e
        } catch (_: IOException) {
            return false
        } finally {
            runCatching { sock.close() }
        }
    }

    @Throws(IOException::class)
    open fun connectStls(
        tlsPort: Int,
        connectTimeoutMs: Int = 2500,
        handshakeTimeoutMs: Int = 8000,
    ): LocalAdbSession {
        val raw = rawSocketOpener.open(tlsPort, connectTimeoutMs, handshakeTimeoutMs)
        var ssl: SSLSocket? = null
        try {
            val rawOut = raw.getOutputStream()
            val rawIn = raw.getInputStream()
            AdbWireCodec.writePacket(
                rawOut, AdbWireCodec.A_CNXN, AdbWireCodec.A_VERSION, AdbWireCodec.MAX_DATA,
                "host::features=".toByteArray(StandardCharsets.UTF_8),
            )
            var gotStls = false
            repeat(4) {
                if (gotStls) return@repeat
                val p = AdbWireCodec.readPacket(rawIn) ?: return@repeat
                if (p.command == AdbWireCodec.A_STLS) gotStls = true
            }
            if (!gotStls) throw LocalAdbAuthException("no A_STLS pre-TLS response on port $tlsPort")
            AdbWireCodec.writePacket(rawOut, AdbWireCodec.A_STLS, AdbWireCodec.A_STLS_VERSION, 0, ByteArray(0))

            val sslSock = stlsSocketWrapper.wrap(raw, LOOPBACK_IP, tlsPort)
            ssl = sslSock
            sslSock.useClientMode = true
            sslSock.enabledProtocols = arrayOf("TLSv1.3")
            sslSock.soTimeout = handshakeTimeoutMs
            sslSock.startHandshake()

            // Device sends A_CNXN first after TLS 1.3 handshake; include in SSLException catch.
            repeat(5) {
                val p = try {
                    AdbWireCodec.readPacket(sslSock.getInputStream())
                } catch (e: SSLException) {
                    throw LocalAdbAuthException("A_STLS rejected certificate during post-handshake CNXN", e)
                } ?: throw EOFException("EOF before post-TLS A_CNXN")
                if (p.command == AdbWireCodec.A_CNXN) {
                    sslSock.soTimeout = 5000
                    // extraClose also closes raw directly in case wrapper/ssl close is overridden.
                    return LocalAdbSession(sslSock, String(p.data, StandardCharsets.UTF_8)) {
                        runCatching { raw.close() }
                    }
                }
            }
            throw LocalAdbAuthException("no post-TLS A_CNXN from adbd")
        } catch (e: LocalAdbAuthException) {
            runCatching { ssl?.close() }
            runCatching { raw.close() }
            throw e
        } catch (e: SSLException) {
            runCatching { ssl?.close() }
            runCatching { raw.close() }
            throw LocalAdbAuthException("A_STLS TLS handshake/certificate rejected", e)
        } catch (e: CancellationException) {
            runCatching { ssl?.close() }
            runCatching { raw.close() }
            throw e
        } catch (t: Throwable) {
            runCatching { ssl?.close() }
            runCatching { raw.close() }
            throw t
        }
    }

    private fun writePublicKeyOffer(out: OutputStream, pubB64: String, comment: String) {
        val payload = ("$pubB64 $comment\u0000").toByteArray(StandardCharsets.UTF_8)
        AdbWireCodec.writePacket(out, AdbWireCodec.A_AUTH, AdbWireCodec.ADB_AUTH_RSAPUBLICKEY, 0, payload)
    }

    companion object {
        private fun buildSslContext(privateKey: PrivateKey, cert: X509Certificate): SSLContext {
            val km = object : KeyManager, javax.net.ssl.X509KeyManager {
                override fun getClientAliases(keyType: String, issuers: Array<java.security.Principal>?): Array<String> = arrayOf("revssh")
                override fun chooseClientAlias(keyType: Array<String>, issuers: Array<java.security.Principal>?, socket: Socket): String = "revssh"
                override fun getServerAliases(keyType: String, issuers: Array<java.security.Principal>?): Array<String>? = null
                override fun chooseServerAlias(keyType: String, issuers: Array<java.security.Principal>?, socket: Socket): String? = null
                override fun getCertificateChain(alias: String): Array<X509Certificate> = arrayOf(cert)
                override fun getPrivateKey(alias: String): PrivateKey = privateKey
            }
            val tm = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(arrayOf(km), arrayOf(tm as TrustManager), SecureRandom())
            return ctx
        }

        const val LOOPBACK_IP = "127.0.0.1"
        private const val MAX_AUTH_STEPS = 10
        const val INITIAL_PK_TOKEN_TIMEOUT_MS = 1500L
        const val PK_ATTEMPT_BASE_INTERVAL_MS = 200L

        internal fun pkAttemptBackoffMs(consecutiveFailures: Int): Long = when {
            consecutiveFailures <= 0 -> PK_ATTEMPT_BASE_INTERVAL_MS
            consecutiveFailures == 1 -> 400L
            consecutiveFailures == 2 -> 800L
            else -> 1500L
        }

        private fun defaultOpenRawSocket(port: Int, connectTimeoutMs: Int, soTimeoutMs: Int): Socket {
            if (port !in 1..65535) throw IllegalArgumentException("port out of range: $port")
            val s = Socket()
            try {
                s.tcpNoDelay = true
                s.connect(InetSocketAddress(InetAddress.getByName(LOOPBACK_IP), port), connectTimeoutMs)
                s.soTimeout = soTimeoutMs
                return s
            } catch (t: Throwable) {
                runCatching { s.close() }
                throw t
            }
        }

        fun probeTcpListen(port: Int, timeoutMs: Int = 200): Boolean {
            if (port !in 1..65535) return false
            return try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(InetAddress.getByName(LOOPBACK_IP), port), timeoutMs)
                    true
                }
            } catch (_: Throwable) {
                false
            }
        }
    }

}

class LocalAdbSession(
    private val socket: Socket,
    val banner: String = "",
    private val extraClose: () -> Unit = {},
) : AdbCommandChannel {
    private var nextLocalId = 1

    override fun callServiceBlocking(service: String, timeoutMs: Long): AdbServiceResult {
        val start = System.nanoTime()
        val localId = nextLocalId++
        val req = (service + "\u0000").toByteArray(StandardCharsets.UTF_8)
        val baos = ByteArrayOutputStream()
        var sawOkay = false
        var remoteId = 0
        val deadline = start + timeoutMs * 1_000_000L
        val reader = ResumablePacketReader(socket.getInputStream())

        try {
            AdbWireCodec.writePacket(socket.getOutputStream(), AdbWireCodec.A_OPEN, localId, 0, req)
            while (System.nanoTime() < deadline) {
                val p = try {
                    reader.readUntil({ ms -> socket.soTimeout = ms }, deadline)
                } catch (_: SocketTimeoutException) {
                    break // Full timeoutMs budget consumed without complete next frame.
                }
                if (p.arg1 != localId) continue
                when (p.command) {
                    AdbWireCodec.A_OKAY -> {
                        if (!sawOkay) {
                            sawOkay = true
                            remoteId = p.arg0
                        }
                    }
                    AdbWireCodec.A_WRTE -> {
                        baos.write(p.data, 0, p.data.size)
                        AdbWireCodec.writePacket(
                            socket.getOutputStream(), AdbWireCodec.A_OKAY, localId,
                            if (remoteId != 0) remoteId else p.arg0, ByteArray(0),
                        )
                    }
                    AdbWireCodec.A_CLSE -> {
                        runCatching {
                            AdbWireCodec.writePacket(socket.getOutputStream(), AdbWireCodec.A_CLSE, localId, remoteId, ByteArray(0))
                        }
                        return result(start, baos, cleanClose = true, eof = false, timeout = false, ex = null)
                    }
                    else -> Unit
                }
            }
            return result(start, baos, cleanClose = false, eof = false, timeout = true, ex = null)
        } catch (e: EOFException) {
            return result(start, baos, cleanClose = false, eof = true, timeout = false, ex = e.javaClass.simpleName)
        } catch (e: SocketException) {
            return result(start, baos, cleanClose = false, eof = true, timeout = false, ex = e.javaClass.simpleName)
        }
    }

    private fun result(start: Long, baos: ByteArrayOutputStream, cleanClose: Boolean, eof: Boolean, timeout: Boolean, ex: String?): AdbServiceResult {
        val ms = ((System.nanoTime() - start) / 1_000_000L)
        return AdbServiceResult(
            text = AdbWireCodec.baosToString(baos, 65536),
            cleanClose = cleanClose,
            eof = eof,
            timeout = timeout,
            elapsedMs = ms,
            exceptionClass = ex,
        )
    }

    override fun close() {
        runCatching { socket.close() }
        runCatching { extraClose() }
    }
}
