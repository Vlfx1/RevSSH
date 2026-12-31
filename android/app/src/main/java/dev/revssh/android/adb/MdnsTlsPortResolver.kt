package dev.revssh.android.adb

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume

/** Pure seam over NsdManager discovery/resolve + MulticastLock lifecycle for JVM tests. */
interface MdnsDiscoverySession {
    /** Starts service discovery and acquiring multicast lock (best effort). */
    fun start(callbacks: MdnsCallbacks)
    fun resolveService(serviceHandle: Any)
    fun stopServiceDiscovery()
    fun releaseMulticastLock()
}

interface MdnsCallbacks {
    fun onFound(serviceHandle: Any)
    fun onResolved(port: Int)
    fun onResolveFailed()
    fun onStartFailed()
}

/** Discovers local A_STLS TLS port via NsdManager mDNS resolveService on Wi-Fi. */
class MdnsTlsPortResolver private constructor(
    private val sessionFactory: () -> MdnsDiscoverySession?,
) : TlsPortResolver {
    constructor(context: Context) : this({ AndroidMdnsSession(context.applicationContext) })

    internal constructor(session: MdnsDiscoverySession?) : this({ session })

    override suspend fun resolveTlsPort(timeoutMs: Long): Int? = withContext(Dispatchers.IO) {
        resolveMdnsTlsPort(sessionFactory(), timeoutMs)
    }

    companion object {
        const val SERVICE_TYPE = "_adb-tls-connect._tcp"
    }
}

internal suspend fun resolveMdnsTlsPort(session: MdnsDiscoverySession?, timeoutMs: Long): Int? {
    if (session == null) return null
    // Single shared once-only cleanup gate across all four exit paths.
    val cleaned = AtomicBoolean(false)
    val cleanup: () -> Unit = {
        if (cleaned.compareAndSet(false, true)) {
            runCatching { session.stopServiceDiscovery() }
            runCatching { session.releaseMulticastLock() }
        }
    }

    return try {
        withTimeoutOrNull(timeoutMs) {
            suspendCancellableCoroutine<Int?> { cont ->
                val resumed = AtomicBoolean(false)
                val resolveInFlight = AtomicBoolean(false)

                val finishWith: (Int?) -> Unit = { port ->
                    if (resumed.compareAndSet(false, true) && cont.isActive) {
                        cleanup()
                        cont.resume(port)
                    } else if (!cont.isActive) {
                        cleanup()
                    }
                }

                cont.invokeOnCancellation { cleanup() }

                try {
                    session.start(object : MdnsCallbacks {
                        override fun onFound(serviceHandle: Any) {
                            if (!cont.isActive || !resolveInFlight.compareAndSet(false, true)) return
                            try {
                                session.resolveService(serviceHandle)
                            } catch (_: Throwable) {
                                resolveInFlight.set(false)
                            }
                        }

                        override fun onResolved(port: Int) {
                            if (port <= 0) {
                                // Invalid port releases in-flight flag so next service can be resolved.
                                resolveInFlight.set(false)
                                return
                            }
                            finishWith(port)
                        }

                        override fun onResolveFailed() {
                            resolveInFlight.set(false)
                        }

                        override fun onStartFailed() {
                            finishWith(null)
                        }
                    })
                } catch (e: CancellationException) {
                    cleanup()
                    throw e
                } catch (_: Throwable) {
                    finishWith(null)
                }
            }
        }
    } catch (e: CancellationException) {
        throw e
    } catch (_: Throwable) {
        null
    } finally {
        cleanup()
    }
}

private class AndroidMdnsSession(private val appContext: Context) : MdnsDiscoverySession {
    private var nm: NsdManager? = null
    private var listener: NsdManager.DiscoveryListener? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private var callbacks: MdnsCallbacks? = null

    override fun start(callbacks: MdnsCallbacks) {
        this.callbacks = callbacks
        val manager = appContext.getSystemService(NsdManager::class.java)
        if (manager == null) {
            callbacks.onStartFailed()
            return
        }
        nm = manager

        try {
            val wm = appContext.getSystemService(WifiManager::class.java)
            val lock = wm?.createMulticastLock("revssh-tls-mdns")
            lock?.let {
                runCatching { it.setReferenceCounted(false) }
                runCatching { it.acquire() }
                multicastLock = it
            }
        } catch (_: Throwable) {
            multicastLock = null
        }

        val l = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) {}

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                this@AndroidMdnsSession.callbacks?.onFound(serviceInfo)
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {}
            override fun onDiscoveryStopped(serviceType: String) {}

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                this@AndroidMdnsSession.callbacks?.onStartFailed()
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }
        listener = l
        manager.discoverServices(MdnsTlsPortResolver.SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, l)
    }

    @Suppress("DEPRECATION")
    override fun resolveService(serviceHandle: Any) {
        val manager = nm ?: throw IllegalStateException("NsdManager unavailable")
        val info = serviceHandle as? NsdServiceInfo ?: throw IllegalArgumentException("invalid NsdServiceInfo handle")
        manager.resolveService(
            info,
            object : NsdManager.ResolveListener {
                override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                    callbacks?.onResolveFailed()
                }

                override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                    callbacks?.onResolved(serviceInfo.port)
                }
            },
        )
    }

    override fun stopServiceDiscovery() {
        val manager = nm
        val l = listener ?: return
        listener = null
        if (manager != null) runCatching { manager.stopServiceDiscovery(l) }
    }

    override fun releaseMulticastLock() {
        val lock = multicastLock ?: return
        multicastLock = null
        runCatching { if (lock.isHeld) lock.release() }
    }
}
