package dev.revssh.android

import android.app.Activity
import android.app.Application
import android.os.Bundle
import dev.revssh.android.core.KeepAlivePrefs
import dev.revssh.android.service.NotificationChannels
import dev.revssh.android.service.RecentsExclusion
import dev.revssh.android.service.ServiceController

/**
 * Thin Application shell. It only creates notification channels and registers
 * zero-write recents-exclusion lifecycle callbacks; it never starts the
 * foreground service (the boot receiver is the sole boot path).
 */
class RevsshApp : Application() {
    override fun onCreate() {
        super.onCreate()
        NotificationChannels.ensureCreated(this)
        registerActivityLifecycleCallbacks(recentsCallbacks)
    }

    private val recentsCallbacks = object : ActivityLifecycleCallbacks {
        override fun onActivityResumed(activity: Activity) = syncRecents(activity)

        override fun onActivityPaused(activity: Activity) = syncRecents(activity)

        private fun syncRecents(activity: Activity) {
            val prefs = KeepAlivePrefs(activity.applicationContext)
            RecentsExclusion.sync(
                readFlag = { prefs.excludeFromRecents },
                apply = { exclude ->
                    ServiceController.applyExcludeFromRecents(activity.applicationContext, exclude)
                },
            )
        }

        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivityStopped(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
        override fun onActivityDestroyed(activity: Activity) = Unit
    }
}
