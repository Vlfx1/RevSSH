package dev.revssh.android.service

import android.content.pm.ServiceInfo

object BootStartPolicy {
    /** BootReceiver is the only boot-start path; Application.onCreate never starts FGS. */
    fun shouldStart(keepAliveEnabled: Boolean, autoStartOnBoot: Boolean, hasConfig: Boolean): Boolean =
        keepAliveEnabled && autoStartOnBoot && hasConfig
}

object ServiceStartPolicy {
    /**
     * Tunnel execution is deliberately decoupled from POST_NOTIFICATIONS and
     * from both notification-channel states: disabling notifications or muting
     * a channel must never stop the reverse tunnel.
     */
    fun shouldRunTunnel(configPresent: Boolean, keepAliveEnabled: Boolean): Boolean =
        configPresent && keepAliveEnabled

    fun foregroundTypeForSdk(sdkInt: Int): Int =
        if (sdkInt >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
}
