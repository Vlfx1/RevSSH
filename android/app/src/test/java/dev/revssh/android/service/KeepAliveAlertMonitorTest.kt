package dev.revssh.android.service

import dev.revssh.android.tunnel.TunnelState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class KeepAliveAlertMonitorTest {
    private class Harness(var canDeliver: Boolean = true) {
        var now = 1_000L
        val deliveries = mutableListOf<AlertKind>()
        val gate = AlertGate(debounceMs = 60_000L, clock = { now })
        val policy = AlertPolicy(
            gate = gate,
            canDeliver = { canDeliver },
            deliver = { deliveries += it },
        )
        val monitor = KeepAliveAlertMonitor(policy)
    }

    private fun newScope(): CoroutineScope =
        CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)

    @Test
    fun shizukuLossAlertsWithoutUiCollectingFakeFlow() {
        val h = Harness()
        val scope = newScope()
        try {
            val flow = MutableStateFlow(true)
            h.monitor.collectShizuku(scope, flow)
            assertTrue(h.deliveries.isEmpty())
            flow.value = false
            assertEquals(listOf(AlertKind.SHIZUKU_LOST), h.deliveries)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun abnormalTunnelStatesRaiseTunnelDisconnectedAlert() {
        val h = Harness()
        val scope = newScope()
        try {
            val flow = MutableStateFlow<TunnelState>(TunnelState.Idle)
            h.monitor.collectTunnel(scope, flow)
            flow.value = TunnelState.Error("boom")
            assertEquals(1, h.deliveries.size)
            h.now += 60_000L
            flow.value = TunnelState.HostKeyMismatch("host key mismatch")
            assertEquals(2, h.deliveries.size)
            h.now += 60_000L
            flow.value = TunnelState.Blacklisted("blacklisted")
            assertEquals(3, h.deliveries.size)
            assertTrue(h.deliveries.all { it == AlertKind.TUNNEL_DISCONNECTED })
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun normalTunnelStatesDoNotRaiseAlerts() {
        val h = Harness()
        val scope = newScope()
        try {
            val flow = MutableStateFlow<TunnelState>(TunnelState.Idle)
            h.monitor.collectTunnel(scope, flow)
            flow.value = TunnelState.PendingApproval("SHA256:abc")
            flow.value = TunnelState.Connecting
            flow.value = TunnelState.Connected("127.0.1.2:2222")
            flow.value = TunnelState.Idle
            assertTrue(h.deliveries.isEmpty())
            assertFalse(KeepAliveAlertMonitor.isAbnormalTunnelState(TunnelState.Connecting))
            assertTrue(KeepAliveAlertMonitor.isAbnormalTunnelState(TunnelState.Error("x")))
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun userInitiatedStopSuppressesAllBackgroundAlerts() {
        val h = Harness()
        val scope = newScope()
        try {
            val shizuku = MutableStateFlow(true)
            val tunnel = MutableStateFlow<TunnelState>(TunnelState.Connecting)
            h.monitor.collectShizuku(scope, shizuku, userInitiatedStop = { true })
            h.monitor.collectTunnel(scope, tunnel, userInitiatedStop = { true })
            shizuku.value = false
            tunnel.value = TunnelState.Error("boom")
            assertTrue(h.deliveries.isEmpty())
            assertEquals(
                AlertDecision.SUPPRESS_USER_STOPPED,
                h.monitor.onShizukuAlive(false, userInitiatedStop = true),
            )
            assertTrue(h.deliveries.isEmpty())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun debounceSuppressesRepeatedFaultsPerKind() {
        val h = Harness()
        val scope = newScope()
        try {
            val flow = MutableStateFlow(true)
            h.monitor.collectShizuku(scope, flow)
            flow.value = false
            flow.value = true
            flow.value = false
            assertEquals(1, h.deliveries.size)
            h.now += 59_999L
            flow.value = true
            flow.value = false
            assertEquals(1, h.deliveries.size)
            h.now += 1L
            flow.value = true
            flow.value = false
            assertEquals(2, h.deliveries.size)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun channelUnavailableDoesNotConsumeDebounceAndRestoresImmediately() {
        val h = Harness(canDeliver = false)
        assertEquals(AlertDecision.SUPPRESS_CHANNEL_UNAVAILABLE, h.monitor.onShizukuAlive(false))
        assertTrue(h.deliveries.isEmpty())
        h.canDeliver = true
        assertEquals(AlertDecision.EMIT, h.monitor.onShizukuAlive(false))
        assertEquals(listOf(AlertKind.SHIZUKU_LOST), h.deliveries)
        assertEquals(AlertDecision.SUPPRESS_DEBOUNCE, h.monitor.onShizukuAlive(false))
    }

    @Test
    fun userStopSignalsAreRecentAndResettable() {
        UserStopSignals.resetForTests()
        assertFalse(UserStopSignals.wasRecentUserStop())
        UserStopSignals.markUserStop()
        assertTrue(UserStopSignals.wasRecentUserStop())
        assertTrue(UserStopSignals.wasRecentUserStop(System.currentTimeMillis() + 1_000L))
        assertFalse(UserStopSignals.wasRecentUserStop(System.currentTimeMillis() + UserStopSignals.DEFAULT_WINDOW_MS + 60_000L))
        UserStopSignals.resetForTests()
        assertFalse(UserStopSignals.wasRecentUserStop())
    }

    @Test
    fun shizukuAliveTrueDoesNotAlert() {
        val h = Harness()
        assertNull(h.monitor.onShizukuAlive(true))
        assertTrue(h.deliveries.isEmpty())
    }
}
