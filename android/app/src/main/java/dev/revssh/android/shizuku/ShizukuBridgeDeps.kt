package dev.revssh.android.shizuku

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

/**
 * Seam between ShizukuUserServiceBridge orchestration and Android/Shizuku runtime.
 * Pure types only so unit tests can inject fake binder lifecycle + fake Parcel pipe.
 */
interface ShizukuBridgeDeps {
    fun isShizukuBinderAlive(): Boolean
    fun hasShizukuPermission(): Boolean
    fun requestShizukuPermission()

    /** Acquires a live UserService binder handle (binding internally if needed). */
    suspend fun acquireServiceBinder(): Any

    /** Unbinds and releases the current UserService connection (idempotent per connection). */
    fun releaseServiceBinder()

    fun isServiceBinderAlive(binder: Any): Boolean

    fun newParcelPair(): Pair<BinderParcel, BinderParcel>

    fun transactService(binder: Any, code: Int, data: BinderParcel, reply: BinderParcel): Boolean

    fun observeShizukuHealthFlow(): Flow<Boolean> =
        flow { emit(isShizukuBinderAlive() && hasShizukuPermission()) }
}
