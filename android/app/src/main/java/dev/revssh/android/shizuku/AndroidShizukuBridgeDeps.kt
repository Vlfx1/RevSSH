package dev.revssh.android.shizuku

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import rikka.shizuku.Shizuku

/** Production ShizukuBridgeDeps backed by real Shizuku UserService lifecycle. */
class AndroidShizukuBridgeDeps(private val appContext: Context) : ShizukuBridgeDeps {
    private val args = Shizuku.UserServiceArgs(
        ComponentName(appContext, RevsshAdbUserService::class.java),
    ).daemon(false).tag("revssh-adb-userservice").version(1)

    private val connectMutex = Mutex()
    private val stateLock = Any()

    @Volatile
    private var boundService: IBinder? = null

    @Volatile
    private var activeConnection: ServiceConnection? = null

    @Volatile
    private var lastPermissionRequestMs = 0L

    override fun isShizukuBinderAlive(): Boolean = try {
        Shizuku.pingBinder()
    } catch (_: Throwable) {
        false
    }

    override fun hasShizukuPermission(): Boolean = try {
        isShizukuBinderAlive() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    } catch (_: Throwable) {
        false
    }

    override fun requestShizukuPermission() {
        if (!isShizukuBinderAlive() || hasShizukuPermission()) return
        val now = System.currentTimeMillis()
        synchronized(this) {
            if (now - lastPermissionRequestMs < PERMISSION_REQUEST_INTERVAL_MS) return
            lastPermissionRequestMs = now
        }
        runCatching { Shizuku.requestPermission(REQUEST_PERMISSION_CODE) }
    }

    override suspend fun acquireServiceBinder(): Any = connectMutex.withLock {
        if (!isShizukuBinderAlive()) throw IllegalStateException("Shizuku binder is not alive")
        if (!hasShizukuPermission()) {
            requestShizukuPermission()
            throw SecurityException("Shizuku permission is not granted to RevSSH")
        }
        boundService?.let { existing ->
            if (isServiceBinderAlive(existing)) return@withLock existing
        }
        bindFreshService()
    }

    private suspend fun bindFreshService(): IBinder {
        // Detach and unbind any stale/previous connection before installing a new one.
        releaseServiceBinder()

        val deferred = CompletableDeferred<IBinder>()
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                if (service != null) deferred.complete(service) else deferred.completeExceptionally(
                    IllegalStateException("Shizuku UserService returned null binder"),
                )
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                synchronized(stateLock) { boundService = null }
                if (!deferred.isCompleted) {
                    deferred.completeExceptionally(IllegalStateException("Shizuku UserService disconnected"))
                }
            }
        }
        synchronized(stateLock) {
            activeConnection = conn
            boundService = null
        }

        try {
            Shizuku.bindUserService(args, conn)
        } catch (t: Throwable) {
            cleanupFailedConnection(conn)
            throw IllegalStateException("Shizuku bindUserService failed: ${t.javaClass.simpleName}", t)
        }

        return try {
            val binder = withTimeout(BIND_TIMEOUT_MS) { deferred.await() }
            synchronized(stateLock) {
                if (activeConnection === conn) boundService = binder
            }
            binder
        } catch (e: CancellationException) {
            cleanupFailedConnection(conn)
            throw e
        } catch (t: Throwable) {
            cleanupFailedConnection(conn)
            throw t
        }
    }

    private fun cleanupFailedConnection(conn: ServiceConnection) {
        val shouldUnbind = synchronized(stateLock) {
            val wasActive = activeConnection === conn
            if (wasActive) activeConnection = null
            if (wasActive) boundService = null
            wasActive
        }
        if (shouldUnbind) {
            runCatching { Shizuku.unbindUserService(args, conn, true) }
        }
    }

    override fun releaseServiceBinder() {
        val conn = synchronized(stateLock) {
            boundService = null
            val c = activeConnection
            activeConnection = null
            c
        }
        if (conn != null) {
            runCatching { Shizuku.unbindUserService(args, conn, true) }
        }
    }

    override fun isServiceBinderAlive(binder: Any): Boolean {
        if (binder !is IBinder) return false
        return try {
            binder.isBinderAlive && binder.pingBinder()
        } catch (_: Throwable) {
            false
        }
    }

    override fun newParcelPair(): Pair<BinderParcel, BinderParcel> =
        AndroidBinderParcel.obtain() to AndroidBinderParcel.obtain()

    override fun transactService(binder: Any, code: Int, data: BinderParcel, reply: BinderParcel): Boolean {
        if (binder !is IBinder) throw UserServiceTransportException("UserService handle is not an IBinder")
        return binder.transact(code, (data as AndroidBinderParcel).underlyingParcel, (reply as AndroidBinderParcel).underlyingParcel, 0)
    }

    override fun observeShizukuHealthFlow(): Flow<Boolean> = callbackFlow {
        val aliveNow = { isShizukuBinderAlive() && hasShizukuPermission() }
        trySend(aliveNow())

        val receivedListener = Shizuku.OnBinderReceivedListener { trySend(aliveNow()) }
        val deadListener = Shizuku.OnBinderDeadListener { trySend(false) }
        val permListener = Shizuku.OnRequestPermissionResultListener { _, _ -> trySend(aliveNow()) }

        runCatching { Shizuku.addBinderReceivedListener(receivedListener) }
        runCatching { Shizuku.addBinderDeadListener(deadListener) }
        runCatching { Shizuku.addRequestPermissionResultListener(permListener) }

        val ticker = launch {
            while (isActive) {
                delay(HEALTH_POLL_MS)
                trySend(aliveNow())
            }
        }

        awaitClose {
            ticker.cancel()
            runCatching { Shizuku.removeBinderReceivedListener(receivedListener) }
            runCatching { Shizuku.removeBinderDeadListener(deadListener) }
            runCatching { Shizuku.removeRequestPermissionResultListener(permListener) }
        }
    }.distinctUntilChanged()

    companion object {
        private const val BIND_TIMEOUT_MS = 7000L
        private const val HEALTH_POLL_MS = 3000L
        private const val PERMISSION_REQUEST_INTERVAL_MS = 60_000L
        private const val REQUEST_PERMISSION_CODE = 7103
    }
}
