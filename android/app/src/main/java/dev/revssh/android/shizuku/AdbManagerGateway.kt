package dev.revssh.android.shizuku

import android.os.IBinder
import android.os.RemoteException

/**
 * Narrow gateway over android.debug.IAdbManager used by our shell-domain UserService.
 * Only non-destructive debugging authorization / query methods are exposed; the
 * destructive clear-all-keys transaction is never referenced anywhere in this app.
 */
interface AdbManagerGateway {
    fun allowDebugging(alwaysAllow: Boolean, publicKeyB64: String)
    fun allowWirelessDebugging(alwaysAllow: Boolean, bssid: String)
    fun getAdbWirelessPort(): Int
    fun getPairedGuids(): List<String>
}

/**
 * Raw IBinder.transact implementation of IAdbManager over public Parcel APIs only
 * via injectable BinderParcel / BinderParcelCall seams for pure JVM unit tests.
 * Transaction numbers follow IAdbManager.aidl declaration order (1-based).
 */
open class RawAdbManagerGateway(
    private val binder: IBinder,
    private val transactor: BinderParcelCall = BinderParcelCall { b, code, d, r ->
        b.transact(
            code,
            (d as AndroidBinderParcel).underlyingParcel,
            (r as AndroidBinderParcel).underlyingParcel,
            0,
        )
    },
    private val parcelFactory: () -> BinderParcel = { AndroidBinderParcel.obtain() },
) : AdbManagerGateway {

    @Throws(Exception::class)
    override fun allowDebugging(alwaysAllow: Boolean, publicKeyB64: String) {
        val key = AdbKeyCodec.validateAdbPubB64Strict(publicKeyB64)
        callVoid(TX_ALLOW_DEBUGGING) { d ->
            d.writeInt(if (alwaysAllow) 1 else 0)
            d.writeString(key)
        }
    }

    @Throws(Exception::class)
    override fun allowWirelessDebugging(alwaysAllow: Boolean, bssid: String) {
        require(UserServiceProtocol.isValidBssid(bssid)) { "invalid BSSID" }
        callVoid(TX_ALLOW_WIRELESS_DEBUGGING) { d ->
            d.writeInt(if (alwaysAllow) 1 else 0)
            d.writeString(bssid)
        }
    }

    @Throws(Exception::class)
    override fun getAdbWirelessPort(): Int = callWithReply(TX_GET_WIRELESS_PORT) { r -> r.readInt() }

    override fun getPairedGuids(): List<String> = try {
        // Inside Shizuku UserService (shell UID app_process) reflection on the framework
        // stub is permitted; App process itself never touches hidden IAdbManager types.
        val stub = Class.forName("android.debug.IAdbManager\$Stub")
        val proxy = stub.getMethod("asInterface", IBinder::class.java).invoke(null, binder)
            ?: return emptyList()
        val arr = proxy.javaClass.getMethod("getPairedDevices").invoke(proxy) as? Array<*> ?: return emptyList()
        val out = ArrayList<String>(arr.size)
        for (entry in arr) {
            if (entry == null) continue
            val device = entry.javaClass.getField("device").get(entry) ?: continue
            val guid = device.javaClass.getField("guid").get(device) as? String
            if (!guid.isNullOrEmpty()) out.add(guid)
        }
        out
    } catch (_: Throwable) {
        emptyList()
    }

    private fun callVoid(code: Int, writeArgs: (BinderParcel) -> Unit) {
        val d = parcelFactory()
        val r = parcelFactory()
        try {
            d.writeInterfaceToken(DESCRIPTOR)
            writeArgs(d)
            val ok = transactor.call(binder, code, d, r)
            if (!ok) throw RemoteException("IAdbManager transact returned false for code $code")
            r.readException()
        } finally {
            d.recycle()
            r.recycle()
        }
    }

    private fun <T> callWithReply(code: Int, readReply: (BinderParcel) -> T): T {
        val d = parcelFactory()
        val r = parcelFactory()
        try {
            d.writeInterfaceToken(DESCRIPTOR)
            val ok = transactor.call(binder, code, d, r)
            if (!ok) throw RemoteException("IAdbManager transact returned false for code $code")
            r.readException()
            return readReply(r)
        } finally {
            d.recycle()
            r.recycle()
        }
    }

    fun interface BinderParcelCall {
        fun call(binder: IBinder, code: Int, data: BinderParcel, reply: BinderParcel): Boolean
    }

    companion object {
        const val DESCRIPTOR = "android.debug.IAdbManager"
        const val TX_ALLOW_DEBUGGING = 1
        const val TX_ALLOW_WIRELESS_DEBUGGING = 4
        const val TX_GET_WIRELESS_PORT = 10
    }
}
