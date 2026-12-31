package dev.revssh.android.shizuku

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import java.util.concurrent.atomic.AtomicBoolean

/**
 * ShizukuAdbBridge routing IAdbManager calls through RevsshAdbUserService.
 * Lifecycle/unbind rules:
 * - Business STATUS_ERROR (UserServiceBusinessException) NEVER unbinds the UserService.
 * - Only transport failure (RemoteException/DeadObjectException/transact failure) or
 *   Shizuku binder death invalidates the binding, and unbinds at most once per connection.
 */
class ShizukuUserServiceBridge internal constructor(
    private val deps: ShizukuBridgeDeps,
) : ShizukuAdbBridge {
    constructor(context: Context) : this(AndroidShizukuBridgeDeps(context.applicationContext))

    private val bindingHeld = AtomicBoolean(false)

    @Volatile
    private var lastPermissionRequestMs = 0L

    override fun isBinderAlive(): Boolean = deps.isShizukuBinderAlive()

    override fun hasPermission(): Boolean = try {
        isBinderAlive() && deps.hasShizukuPermission()
    } catch (_: Throwable) {
        false
    }

    override fun maybeRequestPermission() {
        if (!isBinderAlive() || hasPermission()) return
        val now = System.currentTimeMillis()
        synchronized(this) {
            if (now - lastPermissionRequestMs < PERMISSION_REQUEST_INTERVAL_MS) return
            lastPermissionRequestMs = now
        }
        try {
            deps.requestShizukuPermission()
        } catch (_: Throwable) {
            // Never crash background service if permission UI cannot be shown.
        }
    }

    override suspend fun getWirelessTlsPort(): Int = withUserService { binder ->
        transactUserService(binder, UserServiceProtocol.OP_GET_WIRELESS_PORT, {}) { r -> r.readInt() }
    }

    override suspend fun allowDebugging(pubKeyB64: String) {
        val canonical = AdbKeyCodec.validateAdbPubB64Strict(pubKeyB64)
        withUserService { binder ->
            transactUserService(
                binder,
                UserServiceProtocol.OP_ALLOW_DEBUGGING,
                writeArgs = { d -> d.writeString(canonical) },
            ) { _ -> }
        }
    }

    override suspend fun isPubKeyPaired(pubKeyB64: String): Boolean {
        val canonical = AdbKeyCodec.validateAdbPubB64Strict(pubKeyB64)
        return withUserService { binder ->
            transactUserService(
                binder,
                UserServiceProtocol.OP_IS_KEY_PAIRED,
                writeArgs = { d -> d.writeString(canonical) },
            ) { r ->
                r.readInt() == 1
            }
        }
    }

    override suspend fun enableWifiTlsPort(): Int = withUserService { binder ->
        transactUserService(binder, UserServiceProtocol.OP_ENABLE_WIFI_TLS, {}) { r -> r.readInt() }
    }

    override fun observeAlive(): Flow<Boolean> = deps.observeShizukuHealthFlow()

    fun closeBinding() {
        invalidateBinding()
    }

    private suspend fun <T> withUserService(block: suspend (Any) -> T): T {
        try {
            val binder = deps.acquireServiceBinder()
            bindingHeld.set(true)
            return block(binder)
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            val alive = try { deps.isShizukuBinderAlive() } catch (_: Throwable) { false }
            if (shouldInvalidateUserServiceBinding(t, shizukuBinderAlive = alive)) {
                invalidateBinding()
            }
            throw t
        }
    }

    private fun invalidateBinding() {
        if (bindingHeld.getAndSet(false)) {
            runCatching { deps.releaseServiceBinder() }
        }
    }

    private fun <T> transactUserService(
        binder: Any,
        op: Int,
        writeArgs: (BinderParcel) -> Unit,
        readReply: (BinderParcel) -> T,
    ): T {
        val pair = deps.newParcelPair()
        val d = pair.first
        val r = pair.second
        try {
            d.writeInterfaceToken(UserServiceProtocol.INTERFACE_TOKEN)
            writeArgs(d)
            val ok = try {
                deps.transactService(binder, op, d, r)
            } catch (e: CancellationException) {
                throw e
            } catch (e: SecurityException) {
                throw e
            } catch (t: Throwable) {
                throw UserServiceTransportException("UserService transact threw op=$op", t)
            }
            if (!ok) throw UserServiceTransportException("UserService transact op=$op returned false")
            r.readException()
            val status = r.readInt()
            if (status != UserServiceProtocol.STATUS_OK) {
                val detail = try { r.readString() } catch (_: Exception) { null }
                throw UserServiceBusinessException(detail ?: "UserService op=$op failed", op)
            }
            return readReply(r)
        } finally {
            d.recycle()
            r.recycle()
        }
    }

    companion object {
        private const val PERMISSION_REQUEST_INTERVAL_MS = 60_000L
    }
}
