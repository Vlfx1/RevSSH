package dev.revssh.android.shizuku

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

/**
 * Pure-Kotlin seam over Shizuku + UserService used by LocalAdbController.
 * Unit tests inject in-memory fakes without loading any Android/Shizuku classes.
 */
interface ShizukuAdbBridge {
    fun isBinderAlive(): Boolean
    fun hasPermission(): Boolean
    fun maybeRequestPermission()

    @Throws(Exception::class)
    suspend fun getWirelessTlsPort(): Int

    @Throws(Exception::class)
    suspend fun allowDebugging(pubKeyB64: String)

    @Throws(Exception::class)
    suspend fun isPubKeyPaired(pubKeyB64: String): Boolean

    @Throws(Exception::class)
    suspend fun enableWifiTlsPort(): Int

    fun observeAlive(): Flow<Boolean> = flow { emit(isBinderAlive() && hasPermission()) }
}
