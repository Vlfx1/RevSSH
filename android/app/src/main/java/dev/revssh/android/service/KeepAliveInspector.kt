package dev.revssh.android.service

import android.app.NotificationManager
import android.content.ComponentName
import android.content.Context
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat

data class KeepAliveSnapshot(
    val serviceRunning: Boolean,
    val notificationsAllowed: Boolean,
    val keepAliveChannelEnabled: Boolean,
    val alertsChannelEnabled: Boolean,
    val ignoringBatteryOptimizations: Boolean,
    val accessibilityEnabled: Boolean,
    val excludeFromRecents: Boolean,
    val autoStartOnBoot: Boolean,
)

object KeepAliveInspector {
    fun inspect(
        context: Context,
        excludeFromRecents: Boolean,
        autoStartOnBoot: Boolean,
    ): KeepAliveSnapshot {
        val manager = context.getSystemService(NotificationManager::class.java)
        return KeepAliveSnapshot(
            serviceRunning = TunnelKeepAliveService.isRunning(),
            notificationsAllowed = notificationsAllowed(context),
            keepAliveChannelEnabled = isChannelEnabled(
                manager?.getNotificationChannel(NotificationChannels.CHANNEL_KEEPALIVE)?.importance,
            ),
            alertsChannelEnabled = isChannelEnabled(
                manager?.getNotificationChannel(NotificationChannels.CHANNEL_ALERTS)?.importance,
            ),
            ignoringBatteryOptimizations = isIgnoringBatteryOptimizations(context),
            accessibilityEnabled = isAccessibilityEnabled(context),
            excludeFromRecents = excludeFromRecents,
            autoStartOnBoot = autoStartOnBoot,
        )
    }

    fun notificationsAllowed(context: Context): Boolean =
        NotificationManagerCompat.from(context).areNotificationsEnabled()

    fun isChannelEnabled(importance: Int?): Boolean =
        importance != null && importance != NotificationManager.IMPORTANCE_NONE

    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        val powerManager = context.getSystemService(PowerManager::class.java) ?: return false
        return try {
            powerManager.isIgnoringBatteryOptimizations(context.packageName)
        } catch (_: RuntimeException) {
            false
        }
    }

    fun isAccessibilityEnabled(context: Context): Boolean {
        val enabledFlag = try {
            Settings.Secure.getInt(context.contentResolver, Settings.Secure.ACCESSIBILITY_ENABLED, 0)
        } catch (_: RuntimeException) {
            0
        }
        val enabledServices = try {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        } catch (_: RuntimeException) {
            null
        }
        val component = ComponentName(context, KeepAliveAccessibilityService::class.java)
        return isAccessibilityEnabled(
            enabledFlag,
            enabledServices,
            component.flattenToString(),
            component.flattenToShortString(),
        )
    }

    fun isAccessibilityEnabled(
        enabledFlag: Int,
        enabledServices: String?,
        vararg candidates: String,
    ): Boolean {
        if (enabledFlag != 1 || enabledServices.isNullOrBlank()) return false
        val entries = enabledServices.split(':')
        return candidates.any { candidate ->
            entries.any { entry -> entry.equals(candidate, ignoreCase = true) }
        }
    }
}
