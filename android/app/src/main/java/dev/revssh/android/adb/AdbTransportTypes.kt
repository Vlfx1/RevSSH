package dev.revssh.android.adb

import dev.revssh.android.shizuku.ShizukuAdbBridge

data class AdbServiceResult(
    val text: String,
    val cleanClose: Boolean,
    val eof: Boolean,
    val timeout: Boolean,
    val elapsedMs: Long,
    val exceptionClass: String? = null,
)

/** Minimal stream handle on an authenticated local ADB session. */
interface AdbCommandChannel : AutoCloseable {
    fun callServiceBlocking(service: String, timeoutMs: Long): AdbServiceResult
    override fun close()
}

fun interface TlsPortResolver {
    suspend fun resolveTlsPort(timeoutMs: Long): Int?
}

interface AdbLocalStateStore {
    var lastPort: Int
    var manualDisabled: Boolean
}

/** Seam between LocalAdbController orchestration and socket-level local ADB client. */
interface AdbLocalTransport {
    fun openLegacy(port: Int, allowOwnKeyOffer: Boolean = false): AdbCommandChannel
    fun openStls(tlsPort: Int): AdbCommandChannel

    /**
     * Drives a local non-TLS ADB handshake using an intentionally invalid signature
     * followed by RSAPUBLICKEY for pubKeyB64 (to trigger the system 'PK' prompt for
     * that exact public key even if our own key is already authorized), while polling
     * pkAttempt (allowDebugging) until A_CNXN or timeout. Socket always closed before return.
     */
    suspend fun authorizeViaPkPrompt(
        port: Int,
        pubKeyB64: String,
        bridge: ShizukuAdbBridge,
        timeoutMs: Long = 6000L,
    ): Boolean

    suspend fun authorizeOwnKeyViaPkPrompt(
        port: Int,
        bridge: ShizukuAdbBridge,
        timeoutMs: Long = 6000L,
    ): Boolean
}
