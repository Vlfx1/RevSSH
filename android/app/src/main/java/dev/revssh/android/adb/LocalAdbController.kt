package dev.revssh.android.adb

import android.content.Context
import android.content.SharedPreferences
import dev.revssh.android.crypto.EnvelopeFileStore
import dev.revssh.android.crypto.KeystoreCrypto
import dev.revssh.android.shizuku.ShizukuUserServiceBridge
import kotlinx.coroutines.flow.Flow
import java.io.File

/**
 * Contract for T3's Shizuku IAdbManager + local ADB control implementation.
 * T2 only ships this contract and a safe placeholder provider.
 */
interface LocalAdbController {
    suspend fun probeState(): AdbControlState
    suspend fun enableTcp(port: Int): AdbControlResult
    suspend fun disableTcp(): AdbControlResult

    /**
     * Pre-authorizes the cloud ADB RSA public key on the phone via Shizuku so
     * the first `adb connect` does not require an on-device dialog.
     *
     * @param pubKeyB64 base64-encoded Android ADB RSA public key text matching
     * the key token stored in `/data/misc/adb/adb_keys` (single-line base64
     * payload; no PEM/OpenSSH armor, no whitespace, no `user@host` comment).
     * Callers must pass exactly that line/token after trimming only outer
     * whitespace; malformed input must fail closed.
     */
    suspend fun authorizeCloudKey(pubKeyB64: String): AdbControlResult

    /**
     * Background composite health stream: emits false (raising debounced fault alert via
     * service monitor) on external Shizuku stop after recovery, Shizuku permission revocation,
     * or external ADB TCP shutdown when expected/previously listening; never emits false for
     * manualDisabled, self-operation suppression, or self-op-caused Shizuku exit with port listening.
     */
    fun observeShizukuAlive(): Flow<Boolean>
}

/** T3 wiring point: constructs the real Shizuku + local ADB controller. */
object LocalAdbControllerProvider {
    fun create(context: Context): LocalAdbController {
        val appContext = context.applicationContext
        val dir = File(appContext.noBackupFilesDir, "revssh")
        val keyStore = LocalAdbKeyStore(
            crypto = KeystoreCrypto(),
            store = EnvelopeFileStore(dir, "local_adb_key.envelope"),
        )
        val prefs: SharedPreferences = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val bridge = ShizukuUserServiceBridge(appContext)
        val transport = DefaultAdbLocalTransport(keyProvider = { keyStore.getOrCreate() })
        return LocalAdbControllerImpl(
            bridge = bridge,
            transport = transport,
            stateStore = SharedPrefsAdbLocalStateStore(prefs),
            portProbe = { port -> LocalAdbClient.probeTcpListen(port, 200) },
            tlsPortResolver = MdnsTlsPortResolver(appContext),
        )
    }

    private const val PREFS_NAME = "revssh_local_adb_ctrl"
}

private class SharedPrefsAdbLocalStateStore(
    private val prefs: SharedPreferences,
) : AdbLocalStateStore {
    override var lastPort: Int
        get() = prefs.getInt(KEY_LAST_PORT, LocalAdbControllerImpl.DEFAULT_PORT)
        set(value) {
            prefs.edit().putInt(KEY_LAST_PORT, value).apply()
        }

    override var manualDisabled: Boolean
        get() = prefs.getBoolean(KEY_MANUAL_DISABLED, false)
        set(value) {
            prefs.edit().putBoolean(KEY_MANUAL_DISABLED, value).apply()
        }

    companion object {
        private const val KEY_LAST_PORT = "last_tcp_port"
        private const val KEY_MANUAL_DISABLED = "manual_disabled"
    }
}
