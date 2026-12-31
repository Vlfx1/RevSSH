package dev.revssh.android.shizuku

import java.io.IOException

/** Business failure reported by UserService STATUS_ERROR (never a dead-binder signal). */
class UserServiceBusinessException(message: String, val op: Int? = null) : IllegalStateException(message)

/** Transport-level failure talking to UserService (never produced for STATUS_ERROR). */
class UserServiceTransportException(message: String, cause: Throwable? = null) : IOException(message, cause)

/** Shell-side operations performed inside UserService (receives already-validated canonical keys). */
interface UserServiceBackend {
    fun getWirelessPort(): Int
    fun allowDebugging(canonicalPubB64: String)
    fun isKeyPaired(canonicalPubB64: String): Boolean
    fun enableWifiTls(): Int
}

/**
 * Pure-JVM UserService Binder request dispatcher. Mirrors AIDL Stub layout:
 * caller check -> enforceInterface(interface token) -> read args at correct offsets.
 */
class UserServiceDispatcher(
    private val backend: UserServiceBackend,
    private val callerCheck: () -> Unit,
) {
    fun handle(code: Int, data: BinderParcel, reply: BinderParcel): Boolean {
        if (code !in UserServiceProtocol.OP_PING..UserServiceProtocol.OP_ENABLE_WIFI_TLS) {
            return false
        }
        callerCheck()
        // Must precede every readString: consumes the interface token written by client.
        data.enforceInterface(UserServiceProtocol.INTERFACE_TOKEN)
        when (code) {
            UserServiceProtocol.OP_PING -> writeGuarded(reply, { _, _ -> }) {}
            UserServiceProtocol.OP_GET_WIRELESS_PORT -> writeGuarded(reply, { r, v: Int -> r.writeInt(v) }) {
                backend.getWirelessPort()
            }
            UserServiceProtocol.OP_ALLOW_DEBUGGING -> writeGuarded(reply, { _, _ -> }) {
                val raw = data.readString() ?: throw IllegalArgumentException("missing publicKey")
                val canonical = AdbKeyCodec.validateAdbPubB64Strict(raw)
                backend.allowDebugging(canonical)
            }
            UserServiceProtocol.OP_IS_KEY_PAIRED -> writeGuarded(reply, { r, v: Boolean -> r.writeInt(if (v) 1 else 0) }) {
                val raw = data.readString() ?: throw IllegalArgumentException("missing publicKey")
                val canonical = AdbKeyCodec.validateAdbPubB64Strict(raw)
                backend.isKeyPaired(canonical)
            }
            UserServiceProtocol.OP_ENABLE_WIFI_TLS -> writeGuarded(reply, { r, v: Int -> r.writeInt(v) }) {
                backend.enableWifiTls()
            }
        }
        return true
    }

    private fun <T> writeGuarded(reply: BinderParcel, writeResult: (BinderParcel, T) -> Unit, block: () -> T) {
        try {
            val value = block()
            reply.writeNoException()
            reply.writeInt(UserServiceProtocol.STATUS_OK)
            writeResult(reply, value)
        } catch (e: Exception) {
            // Business/authorization failure is reported as STATUS_ERROR, never process crash.
            reply.writeNoException()
            reply.writeInt(UserServiceProtocol.STATUS_ERROR)
            reply.writeString((e.message ?: e.javaClass.simpleName).take(200))
        }
    }
}

/** Pure UID allowlist rule used by RevsshAdbUserService.enforceCallerIsOurApp. */
fun isCallerAllowedUid(
    callingUid: Int,
    myUid: Int,
    packagesForUid: Array<String>?,
    expectedPackage: String,
): Boolean {
    if (callingUid == myUid) return true
    if (packagesForUid == null) return false
    return packagesForUid.contains(expectedPackage)
}

/**
 * Policy deciding whether a failure warrants tearing down (unbind) the current
 * UserService binding. Business STATUS_ERROR failures NEVER unbind.
 */
fun shouldInvalidateUserServiceBinding(
    error: Throwable,
    shizukuBinderAlive: Boolean,
): Boolean {
    if (error is UserServiceBusinessException) return false
    if (error is SecurityException) return !shizukuBinderAlive
    if (error is UserServiceTransportException) return true
    if (error is java.io.IOException) return true
    // Android DeadObjectException / RemoteException (checked by class name chain to stay JVM-pure).
    var cur: Throwable? = error
    var depth = 0
    while (cur != null && depth < 8) {
        val name = cur.javaClass.name
        if (name == "android.os.DeadObjectException" || name == "android.os.RemoteException") return true
        cur = cur.cause
        depth++
    }
    if (!shizukuBinderAlive) return true
    return false
}
