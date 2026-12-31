package dev.revssh.android.tunnel

import android.content.Context
import dev.revssh.android.adb.AdbControlResult
import dev.revssh.android.config.SlotCache
import dev.revssh.android.core.AppGraph
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.StateFlow
import java.io.File

/**
 * Contract for T3's SSHJ reverse-tunnel core. This interface is deliberately
 * free of transport details so the service/UI layer can stay unchanged when
 * T3 replaces the stub provider below.
 */
interface TunnelEngine {
    val stateFlow: StateFlow<TunnelState>
    suspend fun enroll(): TunnelState
    suspend fun runLoop()
    fun stop()
}

/** T3 wiring point: constructs the real SSHJ TunnelEngine backed by App-private state. */
object TunnelEngineProvider {
    fun create(context: Context, config: TunnelConfig): TunnelEngine {
        val appContext = context.applicationContext
        // Intentionally same file path AppGraph's repository clears on import/reset.
        val slotCache = SlotCache(File(appContext.noBackupFilesDir, "revssh/slot_cache.txt"))
        val networkMonitor = AndroidNetworkMonitor(appContext).apply { start() }
        return SshjTunnelEngine(
            config = config,
            slotStore = SlotCacheStoreAdapter(slotCache),
            networkEpoch = networkMonitor,
            cloudKeyAuthorizer = { pubB64 ->
                try {
                    val r = AppGraph.localAdbController(appContext).authorizeCloudKey(pubB64)
                    r is AdbControlResult.Success
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    false
                }
            },
        )
    }
}

private class SlotCacheStoreAdapter(private val cache: SlotCache) : TunnelSlotStore {
    override fun read(): String? = try {
        cache.read()
    } catch (_: Exception) {
        null
    }

    override fun write(slotAddr: String) {
        if (SlotAddressValidator.isValidSlotAddr(slotAddr)) cache.write(slotAddr)
    }

    override fun clear() {
        runCatching { cache.clear() }
    }
}
