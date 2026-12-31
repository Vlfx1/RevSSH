package dev.revssh.android.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import dev.revssh.android.core.KeepAlivePrefs
import dev.revssh.android.core.RuntimeState
import dev.revssh.android.core.ServiceState

/**
 * The only boot-start path. RevsshApp.onCreate must never start the FGS.
 * FGS start failures are captured into RuntimeState instead of crashing.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val prefs = KeepAlivePrefs(context.applicationContext)
        if (!BootStartPolicy.shouldStart(prefs.keepAliveEnabled, prefs.autoStartOnBoot, prefs.hasConfig)) {
            return
        }
        try {
            ContextCompat.startForegroundService(
                context.applicationContext,
                Intent(context.applicationContext, TunnelKeepAliveService::class.java),
            )
        } catch (e: RuntimeException) {
            RuntimeState.serviceState.value = ServiceState.StartFailed(e.javaClass.simpleName)
        }
    }
}
