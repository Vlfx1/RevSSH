package dev.revssh.android.service

import android.app.Service
import android.content.Intent
import android.os.IBinder
import androidx.core.app.ServiceCompat
import dev.revssh.android.config.LoadResult
import dev.revssh.android.core.AppGraph
import dev.revssh.android.core.KeepAlivePrefs
import dev.revssh.android.core.RuntimeState
import dev.revssh.android.core.ServiceState
import dev.revssh.android.tunnel.TunnelConfig
import dev.revssh.android.tunnel.TunnelEngine
import dev.revssh.android.tunnel.TunnelEngineProvider
import dev.revssh.android.tunnel.TunnelState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * specialUse foreground service that hosts the reverse SSH tunnel.
 *
 * Tunnel execution is intentionally independent of POST_NOTIFICATIONS and of
 * both notification channels: denying notifications or muting/closing a
 * channel never calls stop() on the tunnel engine. Background high-priority
 * alert collection (Shizuku binder loss + abnormal tunnel states) is owned by
 * this service scope, not by any Activity.
 */
class TunnelKeepAliveService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var alertMonitor: KeepAliveAlertMonitor
    private lateinit var supervisor: TunnelEngineSupervisor

    @Volatile
    private var userStopRequested = false

    override fun onCreate() {
        super.onCreate()
        NotificationChannels.ensureCreated(this)
        running = true
        alertMonitor = KeepAliveAlertMonitor(AlertNotifier.createPolicy(applicationContext))
        supervisor = TunnelEngineSupervisor(
            createEngine = { createTunnelEngine() },
            onState = { state ->
                RuntimeState.tunnelState.value = state
                alertMonitor.onTunnelState(state, isUserInitiatedStop())
            },
        )
        alertMonitor.collectShizuku(
            scope,
            AppGraph.localAdbController(applicationContext).observeShizukuAlive(),
            userInitiatedStop = { isUserInitiatedStop() },
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!startForegroundSafely()) return START_NOT_STICKY
        RuntimeState.serviceState.value = ServiceState.Running
        startTunnelIfConfigured()
        return START_STICKY
    }

    override fun onDestroy() {
        userStopRequested = true
        supervisor.close()
        scope.cancel()
        running = false
        RuntimeState.serviceState.value = ServiceState.Stopped
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startForegroundSafely(): Boolean {
        val notification = AlertNotifier.buildKeepAliveNotification(this)
        return try {
            val type = ServiceStartPolicy.foregroundTypeForSdk(android.os.Build.VERSION.SDK_INT)
            ServiceCompat.startForeground(
                this,
                NotificationChannels.KEEPALIVE_NOTIFICATION_ID,
                notification,
                type,
            )
            true
        } catch (e: SecurityException) {
            reportForegroundFailure(e)
            false
        } catch (e: RuntimeException) {
            reportForegroundFailure(e)
            false
        }
    }

    private fun reportForegroundFailure(error: Throwable) {
        RuntimeState.serviceState.value = ServiceState.StartFailed(error.javaClass.simpleName)
        running = false
        stopSelf()
    }

    private fun startTunnelIfConfigured() {
        scope.launch { supervisor.ensureStarted(scope) }
    }

    private suspend fun createTunnelEngine(): TunnelEngine? {
        val prefs = KeepAlivePrefs(applicationContext)
        val loaded = AppGraph.configRepository(applicationContext).load()
        val stored = when (loaded) {
            is LoadResult.Loaded -> loaded.config
            is LoadResult.IdentityOnly -> {
                RuntimeState.tunnelState.value = TunnelState.Error("bootstrap config required")
                return null
            }
            else -> {
                RuntimeState.tunnelState.value = TunnelState.Error("no bootstrap config")
                return null
            }
        }
        if (!ServiceStartPolicy.shouldRunTunnel(true, prefs.keepAliveEnabled)) return null
        val config = TunnelConfig(
            host = stored.bootstrap.host,
            port = stored.bootstrap.port,
            user = stored.bootstrap.user,
            knownHosts = stored.bootstrap.knownHosts,
            fleetKey = stored.bootstrap.fleetKey,
            adbPort = stored.bootstrap.adbPort,
            cloudAdbPubkey = stored.bootstrap.cloudAdbPubkey,
            devicePrivateKeyOpenSsh = stored.identity.privateKeyOpenSsh,
            deviceFingerprint = stored.identity.fingerprint,
        )
        return TunnelEngineProvider.create(applicationContext, config)
    }

    private fun isUserInitiatedStop(): Boolean =
        userStopRequested || UserStopSignals.wasRecentUserStop()

    companion object {
        @Volatile
        private var running = false

        fun isRunning(): Boolean = running
    }
}
