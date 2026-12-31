package dev.revssh.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.media.AudioAttributes
import android.media.RingtoneManager
import dev.revssh.android.R

object NotificationChannels {
    const val CHANNEL_KEEPALIVE = "revssh_keepalive_v1"
    const val CHANNEL_ALERTS = "revssh_alerts_v1"
    const val KEEPALIVE_NOTIFICATION_ID = 2001
    const val ALERTS_NOTIFICATION_ID = 2002

    data class ChannelSpec(
        val id: String,
        val nameRes: Int,
        val descriptionRes: Int,
        val importance: Int,
        val playSound: Boolean,
        val vibrate: Boolean,
        val showBadge: Boolean,
        val lockscreenVisibility: Int,
    )

    fun specs(): List<ChannelSpec> = listOf(
        ChannelSpec(
            id = CHANNEL_ALERTS,
            nameRes = R.string.notification_channel_alerts_name,
            descriptionRes = R.string.notification_channel_alerts_desc,
            importance = NotificationManager.IMPORTANCE_HIGH,
            playSound = true,
            vibrate = true,
            showBadge = true,
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE,
        ),
        ChannelSpec(
            id = CHANNEL_KEEPALIVE,
            nameRes = R.string.notification_channel_keepalive_name,
            descriptionRes = R.string.notification_channel_keepalive_desc,
            importance = NotificationManager.IMPORTANCE_MIN,
            playSound = false,
            vibrate = false,
            showBadge = false,
            lockscreenVisibility = Notification.VISIBILITY_SECRET,
        ),
    )

    fun ensureCreated(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        for (spec in specs()) {
            val channel = NotificationChannel(
                spec.id,
                context.getString(spec.nameRes),
                spec.importance,
            ).apply {
                description = context.getString(spec.descriptionRes)
                setShowBadge(spec.showBadge)
                lockscreenVisibility = spec.lockscreenVisibility
                if (spec.playSound) {
                    setSound(
                        RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION),
                        AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_NOTIFICATION)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                            .build(),
                    )
                } else {
                    setSound(null, null)
                }
                enableVibration(spec.vibrate)
            }
            manager.createNotificationChannel(channel)
        }
    }
}
