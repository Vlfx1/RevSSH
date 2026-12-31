package dev.revssh.android.service

import android.app.ActivityManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.core.content.ContextCompat

object ServiceController {
    fun startService(context: Context): Result<Unit> = try {
        ContextCompat.startForegroundService(
            context,
            Intent(context, TunnelKeepAliveService::class.java),
        )
        Result.success(Unit)
    } catch (e: SecurityException) {
        Result.failure(e)
    } catch (e: RuntimeException) {
        Result.failure(e)
    }

    fun stopService(context: Context) {
        UserStopSignals.markUserStop()
        context.stopService(Intent(context, TunnelKeepAliveService::class.java))
    }

    /**
     * Applies the persisted card-hide flag to every app task without touching
     * any storage. Callers read the cheap plain preference only.
     */
    fun applyExcludeFromRecents(context: Context, exclude: Boolean) {
        try {
            val activityManager = context.getSystemService(ActivityManager::class.java) ?: return
            activityManager.appTasks.forEach { task ->
                try {
                    task.setExcludeFromRecents(exclude)
                } catch (_: RuntimeException) {
                    // Task vanished between enumeration and update.
                }
            }
        } catch (_: RuntimeException) {
            // ROM does not expose app tasks.
        }
    }

    fun openChannelSettings(context: Context) {
        val intent = Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS).apply {
            putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
            putExtra(Settings.EXTRA_CHANNEL_ID, NotificationChannels.CHANNEL_KEEPALIVE)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (!tryStart(context, intent)) openNotificationSettings(context)
    }

    fun openNotificationSettings(context: Context) {
        val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
            putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (!tryStart(context, intent)) openAppDetailsSettings(context)
    }

    fun openBatteryWhitelistSettings(context: Context) {
        val request = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:${context.packageName}")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (tryStart(context, request)) return
        val list = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (tryStart(context, list)) return
        openAppDetailsSettings(context)
    }

    fun openAccessibilitySettings(context: Context) {
        val intent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (!tryStart(context, intent)) openAppDetailsSettings(context)
    }

    fun openAppDetailsSettings(context: Context) {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.parse("package:${context.packageName}")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        tryStart(context, intent)
    }

    fun settingsFallbackOrder(): List<String> = listOf(
        Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS,
        Settings.ACTION_APP_NOTIFICATION_SETTINGS,
        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
    )

    private fun tryStart(context: Context, intent: Intent): Boolean = try {
        context.startActivity(intent)
        true
    } catch (_: ActivityNotFoundException) {
        false
    } catch (_: SecurityException) {
        false
    } catch (_: RuntimeException) {
        false
    }
}
