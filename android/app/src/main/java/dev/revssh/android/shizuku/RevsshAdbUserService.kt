package dev.revssh.android.shizuku

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import rikka.shizuku.SystemServiceHelper

/**
 * Shizuku UserService entry point. Runs inside Shizuku's shell UID process so
 * IAdbManager calls execute with MANAGE_DEBUGGING (caller UID = shell).
 * Not declared in AndroidManifest: Shizuku instantiates it by ComponentName and
 * calls onBind(Intent).
 *
 * Wire protocol (symmetric with ShizukuUserServiceBridge):
 *   caller UID check -> enforceInterface(INTERFACE_TOKEN) -> args at position 0.
 */
class RevsshAdbUserService : Service() {
    @Volatile
    private var localBinder: IBinder? = null

    override fun onCreate() {
        super.onCreate()
        HiddenApiCompat.exemptInUserServiceProcess()
        localBinder = ServiceBinder(this)
    }

    override fun onBind(intent: Intent?): IBinder {
        if (localBinder == null) {
            synchronized(this) {
                if (localBinder == null) localBinder = ServiceBinder(this)
            }
        }
        return localBinder!!
    }

    private class ServiceBinder(private val service: RevsshAdbUserService) : Binder() {
        private val lock = Any()
        private var cachedGateway: AdbManagerGateway? = null
        private var lastBinderRef: IBinder? = null

        private val dispatcher = UserServiceDispatcher(
            backend = ShellGatewayBackend(),
            callerCheck = { enforceCallerIsOurApp() },
        )

        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            val replyParcel: Parcel = reply ?: return super.onTransact(code, data, reply, flags)
            if (code !in UserServiceProtocol.OP_PING..UserServiceProtocol.OP_ENABLE_WIFI_TLS) {
                return super.onTransact(code, data, reply, flags)
            }
            return dispatcher.handle(code, AndroidBinderParcel.wrap(data), AndroidBinderParcel.wrap(replyParcel))
        }

        private inner class ShellGatewayBackend : UserServiceBackend {
            override fun getWirelessPort(): Int = gateway().getAdbWirelessPort()

            override fun allowDebugging(canonicalPubB64: String) {
                gateway().allowDebugging(true, canonicalPubB64)
            }

            override fun isKeyPaired(canonicalPubB64: String): Boolean {
                val guid = AdbKeyCodec.md5FingerprintHex(canonicalPubB64)
                return gateway().getPairedGuids().contains(guid)
            }

            override fun enableWifiTls(): Int = runBlocking { enableWifiTlsInternal() }
        }

        private fun gateway(): AdbManagerGateway = synchronized(lock) {
            val existing = cachedGateway
            if (existing != null) {
                val alive = try {
                    val b = lastBinderRef
                    b != null && b.isBinderAlive && b.pingBinder()
                } catch (_: Throwable) {
                    false
                }
                if (alive) return@synchronized existing
            }
            HiddenApiCompat.exemptInUserServiceProcess()
            val b = resolveAdbBinder() ?: throw IllegalStateException("adb service binder unavailable in UserService")
            lastBinderRef = b
            RawAdbManagerGateway(b).also { cachedGateway = it }
        }

        private fun resolveAdbBinder(): IBinder? = synchronized(lock) {
            lastBinderRef?.let { if (it.isBinderAlive && it.pingBinder()) return@synchronized it }
            val b = try {
                SystemServiceHelper.getSystemService("adb")
            } catch (_: Throwable) {
                null
            } ?: try {
                val sm = Class.forName("android.os.ServiceManager")
                sm.getMethod("getService", String::class.java).invoke(null, "adb") as? IBinder
            } catch (_: Throwable) {
                null
            }
            lastBinderRef = b
            b
        }

        private suspend fun enableWifiTlsInternal(): Int {
            val gw = gateway()
            val existing = try { gw.getAdbWirelessPort() } catch (_: Throwable) { -1 }
            if (existing > 0) return existing
            val bssid = currentBssidInShell() ?: throw IllegalStateException("current Wi-Fi BSSID unavailable")
            gw.allowWirelessDebugging(false, bssid)
            var attempt = 0
            while (attempt < 30) {
                delay(100)
                val p = try { gw.getAdbWirelessPort() } catch (_: Throwable) { -1 }
                if (p > 0) return p
                attempt++
            }
            throw IllegalStateException("wireless TLS port did not come up after allowWirelessDebugging")
        }

        private fun currentBssidInShell(): String? {
            return try {
                val raw = resolveSystemBinder("wifi") ?: return null
                val stub = Class.forName("android.net.wifi.IWifiManager\$Stub")
                val wm = stub.getMethod("asInterface", IBinder::class.java).invoke(null, raw) ?: return null
                val candidates = wm.javaClass.methods.filter { it.name == "getConnectionInfo" }
                for (m in candidates) {
                    try {
                        val info = when (m.parameterTypes.size) {
                            1 -> m.invoke(wm, service.packageName)
                            2 -> m.invoke(wm, service.packageName, null)
                            else -> continue
                        } ?: continue
                        val bssid = info.javaClass.getMethod("getBSSID").invoke(info) as? String
                        if (UserServiceProtocol.isValidBssid(bssid)) return bssid!!.trim()
                    } catch (_: Throwable) {
                        // Try next overload.
                    }
                }
                null
            } catch (_: Throwable) {
                null
            }
        }

        private fun resolveSystemBinder(name: String): IBinder? = try {
            SystemServiceHelper.getSystemService(name)
        } catch (_: Throwable) {
            null
        }

        private fun enforceCallerIsOurApp() {
            val callingUid = Binder.getCallingUid()
            val ourPackage = service.packageName
            val pm = service.packageManager
            val packages: Array<String>? = if (callingUid == Process.myUid()) {
                arrayOf(ourPackage)
            } else {
                pm?.getPackagesForUid(callingUid)
            }
            if (!isCallerAllowedUid(callingUid, Process.myUid(), packages, ourPackage)) {
                throw SecurityException("caller UID $callingUid is not allowed to use RevSSH ADB UserService")
            }
        }
    }
}
