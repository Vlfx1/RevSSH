package dev.revssh.android.tunnel

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkRequest
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** NetworkCallback-backed epoch counter so network changes immediately wake reconnect backoff. */
class AndroidNetworkMonitor(context: Context) : NetworkEpochSource {
    private val appContext = context.applicationContext
    private val epoch = AtomicLong(0L)
    private val closed = AtomicBoolean(false)

    @Volatile
    private var callback: ConnectivityManager.NetworkCallback? = null

    fun start() {
        if (closed.get() || callback != null) return
        val cm = try {
            appContext.getSystemService(ConnectivityManager::class.java)
        } catch (_: Throwable) {
            null
        } ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                epoch.incrementAndGet()
            }

            override fun onLost(network: Network) {
                epoch.incrementAndGet()
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) {
                epoch.incrementAndGet()
            }
        }
        try {
            cm.registerNetworkCallback(NetworkRequest.Builder().build(), cb)
            callback = cb
        } catch (_: Throwable) {
            // Monitoring is an accelerator only; periodic backoff still works.
        }
    }

    override fun currentEpoch(): Long = epoch.get()

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val cb = callback ?: return
        callback = null
        try {
            val cm = appContext.getSystemService(ConnectivityManager::class.java)
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Throwable) {
            // Ignore unregister after process teardown.
        }
    }
}
