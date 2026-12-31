package dev.revssh.android.service

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import dev.revssh.android.R
import dev.revssh.android.ui.SettingsActivity

/** Notification builders and high-priority fault alerts (alerts never gate the tunnel). */
object AlertNotifier {
    private val gate = AlertGate()

    /**
     * Builds a policy backed by the shared debounce gate and Android channel
     * availability. The FGS background monitor holds one such policy for its
     * lifetime so alerts work without any Activity being alive.
     */
    fun createPolicy(context: Context): AlertPolicy {
        val appContext = context.applicationContext
        return AlertPolicy(
            gate = gate,
            canDeliver = { canDeliverAlerts(appContext) },
            deliver = { kind -> postFault(appContext, kind) },
        )
    }

    fun notifyFault(
        context: Context,
        kind: AlertKind,
        userInitiatedStop: Boolean = false,
    ): AlertDecision = createPolicy(context).notify(kind, userInitiatedStop)

    fun buildKeepAliveNotification(context: Context): Notification {
        val settingsIntent = Intent(context, SettingsActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val pending = PendingIntent.getActivity(
            context,
            REQUEST_SETTINGS,
            settingsIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(context, NotificationChannels.CHANNEL_KEEPALIVE)
            .setSmallIcon(R.drawable.ic_stat_revssh)
            .setContentTitle(context.getString(R.string.notification_keepalive_title))
            .setContentText(context.getString(R.string.notification_keepalive_text))
            .setContentIntent(pending)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .addAction(R.drawable.ic_stat_revssh, context.getString(R.string.notification_action_settings), pending)
            .build()
    }

    @SuppressLint("MissingPermission")
    private fun postFault(context: Context, kind: AlertKind) {
        val titleRes: Int
        val textRes: Int
        when (kind) {
            AlertKind.SHIZUKU_LOST -> {
                titleRes = R.string.notification_alert_shizuku_title
                textRes = R.string.notification_alert_shizuku_text
            }
            AlertKind.TUNNEL_DISCONNECTED -> {
                titleRes = R.string.notification_alert_tunnel_title
                textRes = R.string.notification_alert_tunnel_text
            }
        }
        val intent = Intent(context, SettingsActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val pending = PendingIntent.getActivity(
            context,
            REQUEST_SETTINGS,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notification = NotificationCompat.Builder(context, NotificationChannels.CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_stat_revssh)
            .setContentTitle(context.getString(titleRes))
            .setContentText(context.getString(textRes))
            .setStyle(NotificationCompat.BigTextStyle().bigText(context.getString(textRes)))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .setContentIntent(pending)
            .build()
        try {
            NotificationManagerCompat.from(context)
                .notify(NotificationChannels.ALERTS_NOTIFICATION_ID, notification)
        } catch (_: SecurityException) {
            // Denied notification permission never affects tunnel execution.
        }
    }

    fun canDeliverAlerts(context: Context): Boolean {
        if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) return false
        val manager = context.getSystemService(NotificationManager::class.java) ?: return false
        val channel = manager.getNotificationChannel(NotificationChannels.CHANNEL_ALERTS)
        return channel != null && channel.importance != NotificationManager.IMPORTANCE_NONE
    }

    fun resetGateForTests() {
        gate.reset()
    }

    private const val REQUEST_SETTINGS = 2101
}
