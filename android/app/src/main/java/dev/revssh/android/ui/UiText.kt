package dev.revssh.android.ui

import android.content.Context
import dev.revssh.android.R
import dev.revssh.android.adb.AdbControlState
import dev.revssh.android.core.ServiceState
import dev.revssh.android.tunnel.TunnelState

object UiText {
    fun serviceLabel(context: Context, state: ServiceState): String = when (state) {
        ServiceState.Stopped -> context.getString(R.string.status_stopped)
        ServiceState.Running -> context.getString(R.string.status_running)
        is ServiceState.StartFailed -> context.getString(R.string.status_start_failed, state.detail)
    }

    fun tunnelLabel(context: Context, state: TunnelState): String = when (state) {
        TunnelState.Idle -> context.getString(R.string.tunnel_idle)
        is TunnelState.PendingApproval -> context.getString(R.string.tunnel_pending, state.fingerprint) + (state.hint?.let { "\n$it" } ?: "")
        TunnelState.Connecting -> context.getString(R.string.tunnel_connecting)
        is TunnelState.Connected -> context.getString(R.string.tunnel_connected, state.slotAddr)
        is TunnelState.HostKeyMismatch -> context.getString(R.string.tunnel_hostkey_mismatch, state.detail)
        is TunnelState.Blacklisted -> context.getString(R.string.tunnel_blacklisted, state.detail)
        is TunnelState.Error -> context.getString(R.string.tunnel_error, state.detail)
    }

    fun adbLabel(context: Context, state: AdbControlState): String = when (state) {
        AdbControlState.Unknown -> context.getString(R.string.settings_adb_unknown)
        AdbControlState.Disabled -> context.getString(R.string.settings_adb_disabled)
        is AdbControlState.Ready -> {
            if (state.listening && state.tcpPort != null) {
                context.getString(R.string.settings_adb_listening, state.tcpPort)
            } else {
                context.getString(R.string.settings_adb_ready)
            }
        }
        is AdbControlState.ShizukuUnavailable ->
            context.getString(R.string.settings_adb_shizuku_unavailable)
        is AdbControlState.Error -> context.getString(R.string.settings_adb_error, state.detail)
    }
}
