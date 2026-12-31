package dev.revssh.android.core

import android.content.Context
import dev.revssh.android.adb.AdbControlState
import dev.revssh.android.adb.LocalAdbController
import dev.revssh.android.adb.LocalAdbControllerProvider
import dev.revssh.android.config.RevsshConfigRepository
import dev.revssh.android.config.SlotCache
import dev.revssh.android.crypto.EnvelopeFileStore
import dev.revssh.android.crypto.KeystoreCrypto
import dev.revssh.android.tunnel.TunnelState
import kotlinx.coroutines.flow.MutableStateFlow

sealed class ServiceState {
    data object Stopped : ServiceState()
    data object Running : ServiceState()
    data class StartFailed(val detail: String) : ServiceState()
}

object RuntimeState {
    val serviceState = MutableStateFlow<ServiceState>(ServiceState.Stopped)
    val tunnelState = MutableStateFlow<TunnelState>(TunnelState.Idle)
    val adbState = MutableStateFlow<AdbControlState>(AdbControlState.Unknown)
}

/** Cheap plain-text preferences: never used for secrets, safe on lifecycle paths. */
class KeepAlivePrefs(context: Context) {
    private val prefs = context.getSharedPreferences("revssh_keepalive", Context.MODE_PRIVATE)

    var keepAliveEnabled: Boolean
        get() = prefs.getBoolean(KEY_KEEPALIVE, false)
        set(value) = prefs.edit().putBoolean(KEY_KEEPALIVE, value).apply()

    var autoStartOnBoot: Boolean
        get() = prefs.getBoolean(KEY_AUTOSTART, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTOSTART, value).apply()

    var excludeFromRecents: Boolean
        get() = prefs.getBoolean(KEY_EXCLUDE_RECENTS, false)
        set(value) = prefs.edit().putBoolean(KEY_EXCLUDE_RECENTS, value).apply()

    var hasConfig: Boolean
        get() = prefs.getBoolean(KEY_HAS_CONFIG, false)
        set(value) = prefs.edit().putBoolean(KEY_HAS_CONFIG, value).apply()

    companion object {
        private const val KEY_KEEPALIVE = "keep_alive_enabled"
        private const val KEY_AUTOSTART = "auto_start_on_boot"
        private const val KEY_EXCLUDE_RECENTS = "exclude_from_recents"
        private const val KEY_HAS_CONFIG = "has_config"
    }
}

object AppGraph {
    @Volatile
    private var repository: RevsshConfigRepository? = null

    @Volatile
    private var adbController: LocalAdbController? = null

    fun configRepository(context: Context): RevsshConfigRepository {
        repository?.let { return it }
        return synchronized(this) {
            repository ?: buildRepository(context.applicationContext).also { repository = it }
        }
    }

    fun localAdbController(context: Context): LocalAdbController {
        adbController?.let { return it }
        return synchronized(this) {
            adbController ?: LocalAdbControllerProvider.create(context.applicationContext).also { adbController = it }
        }
    }

    internal fun resetForTests() {
        synchronized(this) {
            repository = null
            adbController = null
        }
    }

    private fun buildRepository(context: Context): RevsshConfigRepository {
        val dir = java.io.File(context.noBackupFilesDir, "revssh")
        return RevsshConfigRepository(
            crypto = KeystoreCrypto(),
            store = EnvelopeFileStore(dir, "config.envelope"),
            slotCache = SlotCache(java.io.File(dir, "slot_cache.txt")),
        )
    }
}
