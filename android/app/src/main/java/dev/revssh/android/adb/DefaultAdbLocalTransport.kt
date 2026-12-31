package dev.revssh.android.adb

import dev.revssh.android.shizuku.ShizukuAdbBridge

/** Production AdbLocalTransport binding LocalAdbKeyStore to LocalAdbClient. */
class DefaultAdbLocalTransport(
    private val keyProvider: () -> LocalAdbKeyMaterial,
) : AdbLocalTransport {

    override fun openLegacy(port: Int, allowOwnKeyOffer: Boolean): AdbCommandChannel =
        LocalAdbClient(keyProvider()).connectLegacy(port = port, allowOwnKeyOffer = allowOwnKeyOffer)

    override fun openStls(tlsPort: Int): AdbCommandChannel =
        LocalAdbClient(keyProvider()).connectStls(tlsPort = tlsPort)

    override suspend fun authorizeViaPkPrompt(
        port: Int,
        pubKeyB64: String,
        bridge: ShizukuAdbBridge,
        timeoutMs: Long,
    ): Boolean {
        val client = LocalAdbClient(keyProvider())
        return client.authorizeViaPkPrompt(
            port = port,
            pubB64ToOffer = pubKeyB64,
            comment = "revssh-android",
            timeoutMs = timeoutMs,
            pkAttempt = { bridge.allowDebugging(pubKeyB64) },
        )
    }

    override suspend fun authorizeOwnKeyViaPkPrompt(
        port: Int,
        bridge: ShizukuAdbBridge,
        timeoutMs: Long,
    ): Boolean = authorizeViaPkPrompt(port, keyProvider().pubB64, bridge, timeoutMs)
}
