package dev.revssh.android.service

import dev.revssh.android.tunnel.TunnelState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch

/**
 * Background alert reducer owned by TunnelKeepAliveService (never by an
 * Activity). It maps Shizuku binder loss and abnormal tunnel states to
 * debounced high-priority alerts; notification-channel state is checked inside
 * AlertPolicy and can never stop the tunnel.
 *
 * HostKeyMismatch and Blacklisted are terminal, non-retryable tunnel states.
 * They retain their explicit state in stateFlow/UI and raise the same
 * TUNNEL_DISCONNECTED alert category so the user is notified without the
 * tunnel auto-retrying in a loop.
 */
class KeepAliveAlertMonitor(private val policy: AlertPolicy) {
    fun onShizukuAlive(alive: Boolean, userInitiatedStop: Boolean = false): AlertDecision? {
        if (alive) return null
        return policy.notify(AlertKind.SHIZUKU_LOST, userInitiatedStop)
    }

    fun onTunnelState(state: TunnelState, userInitiatedStop: Boolean = false): AlertDecision? {
        if (!isAbnormalTunnelState(state)) return null
        return policy.notify(AlertKind.TUNNEL_DISCONNECTED, userInitiatedStop)
    }

    fun collectShizuku(
        scope: CoroutineScope,
        flow: Flow<Boolean>,
        userInitiatedStop: () -> Boolean = { false },
    ): Job = scope.launch {
        flow.collect { alive -> onShizukuAlive(alive, userInitiatedStop()) }
    }

    fun collectTunnel(
        scope: CoroutineScope,
        flow: Flow<TunnelState>,
        userInitiatedStop: () -> Boolean = { false },
    ): Job = scope.launch {
        flow.collect { state -> onTunnelState(state, userInitiatedStop()) }
    }

    companion object {
        fun isAbnormalTunnelState(state: TunnelState): Boolean = when (state) {
            is TunnelState.Error,
            is TunnelState.HostKeyMismatch,
            is TunnelState.Blacklisted,
            -> true
            TunnelState.Idle,
            TunnelState.Connecting,
            is TunnelState.Connected,
            is TunnelState.PendingApproval,
            -> false
        }
    }
}
