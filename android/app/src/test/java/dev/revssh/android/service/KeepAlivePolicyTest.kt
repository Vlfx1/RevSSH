package dev.revssh.android.service

import android.app.Notification
import android.app.NotificationManager
import android.content.pm.ServiceInfo
import android.provider.Settings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class KeepAlivePolicyTest {
    @Test
    fun notificationChannelSpecsAreDualAndDistinct() {
        val specs = NotificationChannels.specs()
        assertEquals(2, specs.size)
        val keepAlive = specs.first { it.id == NotificationChannels.CHANNEL_KEEPALIVE }
        val alerts = specs.first { it.id == NotificationChannels.CHANNEL_ALERTS }
        assertTrue(keepAlive.id != alerts.id)
        assertEquals("revssh_keepalive_v1", keepAlive.id)
        assertEquals("revssh_alerts_v1", alerts.id)
        assertEquals(NotificationManager.IMPORTANCE_MIN, keepAlive.importance)
        assertFalse(keepAlive.playSound)
        assertFalse(keepAlive.vibrate)
        assertFalse(keepAlive.showBadge)
        assertEquals(Notification.VISIBILITY_SECRET, keepAlive.lockscreenVisibility)
        assertEquals(NotificationManager.IMPORTANCE_HIGH, alerts.importance)
        assertTrue(alerts.playSound)
        assertTrue(alerts.vibrate)
        assertTrue(alerts.showBadge)
        assertEquals(Notification.VISIBILITY_PRIVATE, alerts.lockscreenVisibility)
    }

    @Test
    fun alertGateEmitsFirstFaultAndDebouncesRepeats() {
        var now = 1_000L
        val gate = AlertGate(debounceMs = 60_000L, clock = { now })
        assertEquals(AlertDecision.EMIT, gate.onEvent(AlertKind.SHIZUKU_LOST))
        assertEquals(AlertDecision.SUPPRESS_DEBOUNCE, gate.onEvent(AlertKind.SHIZUKU_LOST))
        now += 59_999L
        assertEquals(AlertDecision.SUPPRESS_DEBOUNCE, gate.onEvent(AlertKind.SHIZUKU_LOST))
        now += 1L
        assertEquals(AlertDecision.EMIT, gate.onEvent(AlertKind.SHIZUKU_LOST))
    }

    @Test
    fun alertGateDebouncesPerKindIndependently() {
        var now = 5_000L
        val gate = AlertGate(debounceMs = 10_000L, clock = { now })
        assertEquals(AlertDecision.EMIT, gate.onEvent(AlertKind.SHIZUKU_LOST))
        assertEquals(AlertDecision.EMIT, gate.onEvent(AlertKind.TUNNEL_DISCONNECTED))
        assertEquals(AlertDecision.SUPPRESS_DEBOUNCE, gate.onEvent(AlertKind.SHIZUKU_LOST))
        assertEquals(AlertDecision.SUPPRESS_DEBOUNCE, gate.onEvent(AlertKind.TUNNEL_DISCONNECTED))
        now += 10_000L
        assertEquals(AlertDecision.EMIT, gate.onEvent(AlertKind.TUNNEL_DISCONNECTED))
    }

    @Test
    fun alertGateSuppressesUserInitiatedShutdownWithoutFault() {
        val gate = AlertGate(debounceMs = 60_000L, clock = { 2_000L })
        assertEquals(AlertDecision.SUPPRESS_USER_STOPPED, gate.onEvent(AlertKind.SHIZUKU_LOST, true))
        assertEquals(AlertDecision.EMIT, gate.onEvent(AlertKind.SHIZUKU_LOST, false))
    }

    @Test
    fun alertGateResetClearsDebounceState() {
        val gate = AlertGate(debounceMs = 60_000L, clock = { 3_000L })
        assertEquals(AlertDecision.EMIT, gate.onEvent(AlertKind.TUNNEL_DISCONNECTED))
        assertEquals(AlertDecision.SUPPRESS_DEBOUNCE, gate.onEvent(AlertKind.TUNNEL_DISCONNECTED))
        gate.reset()
        assertEquals(AlertDecision.EMIT, gate.onEvent(AlertKind.TUNNEL_DISCONNECTED))
    }

    @Test
    fun bootStartRequiresAllThreeConditions() {
        assertTrue(BootStartPolicy.shouldStart(keepAliveEnabled = true, autoStartOnBoot = true, hasConfig = true))
        assertFalse(BootStartPolicy.shouldStart(keepAliveEnabled = false, autoStartOnBoot = true, hasConfig = true))
        assertFalse(BootStartPolicy.shouldStart(keepAliveEnabled = true, autoStartOnBoot = false, hasConfig = true))
        assertFalse(BootStartPolicy.shouldStart(keepAliveEnabled = true, autoStartOnBoot = true, hasConfig = false))
    }

    @Test
    fun tunnelStartPolicyIgnoresNotificationAvailability() {
        assertTrue(ServiceStartPolicy.shouldRunTunnel(configPresent = true, keepAliveEnabled = true))
        assertFalse(ServiceStartPolicy.shouldRunTunnel(configPresent = false, keepAliveEnabled = true))
        assertFalse(ServiceStartPolicy.shouldRunTunnel(configPresent = true, keepAliveEnabled = false))
    }

    @Test
    fun foregroundTypeUsesSpecialUseFromApi34() {
        assertEquals(0, ServiceStartPolicy.foregroundTypeForSdk(26))
        assertEquals(0, ServiceStartPolicy.foregroundTypeForSdk(33))
        assertEquals(
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            ServiceStartPolicy.foregroundTypeForSdk(34),
        )
        assertEquals(
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            ServiceStartPolicy.foregroundTypeForSdk(35),
        )
    }

    private class FakeFlagStore(initial: Boolean) {
        var value: Boolean = initial
        var writes = 0
        fun read(): Boolean = value
        fun write(newValue: Boolean) {
            value = newValue
            writes += 1
        }
    }

    @Test
    fun recentsSyncAppliesTrueWithoutWriting() {
        val store = FakeFlagStore(true)
        var applied: Boolean? = null
        RecentsExclusion.sync(readFlag = { store.read() }, apply = { applied = it })
        assertEquals(true, applied)
        assertEquals(0, store.writes)
    }

    @Test
    fun recentsSyncAppliesFalseWithoutWriting() {
        val store = FakeFlagStore(false)
        var applied: Boolean? = null
        RecentsExclusion.sync(readFlag = { store.read() }, apply = { applied = it })
        assertEquals(false, applied)
        assertEquals(0, store.writes)
    }

    @Test
    fun recentsSyncIsIdempotentAcrossLifecycleCycles() {
        val store = FakeFlagStore(true)
        val applied = mutableListOf<Boolean>()
        repeat(3) { RecentsExclusion.sync(readFlag = { store.read() }, apply = { applied += it }) }
        assertEquals(listOf(true, true, true), applied)
        assertEquals(0, store.writes)
    }

    @Test
    fun recentsSyncSkipsApplyWhenReadFails() {
        var applied: Boolean? = null
        RecentsExclusion.sync(
            readFlag = { error("read failure") },
            apply = { applied = it },
        )
        assertNull(applied)
    }

    @Test
    fun recentsSyncSwallowsApplyFailure() {
        val store = FakeFlagStore(true)
        RecentsExclusion.sync(
            readFlag = { store.read() },
            apply = { error("apply failure") },
        )
        assertEquals(0, store.writes)
    }

    @Test
    fun inspectorChannelEnabledTreatsNoneAsDisabled() {
        assertFalse(KeepAliveInspector.isChannelEnabled(null))
        assertFalse(KeepAliveInspector.isChannelEnabled(NotificationManager.IMPORTANCE_NONE))
        assertTrue(KeepAliveInspector.isChannelEnabled(NotificationManager.IMPORTANCE_MIN))
        assertTrue(KeepAliveInspector.isChannelEnabled(NotificationManager.IMPORTANCE_HIGH))
    }

    @Test
    fun inspectorAccessibilityParsingMatchesEnabledList() {
        val serviceId = "dev.revssh.android/dev.revssh.android.service.KeepAliveAccessibilityService"
        assertFalse(KeepAliveInspector.isAccessibilityEnabled(0, serviceId, serviceId))
        assertFalse(KeepAliveInspector.isAccessibilityEnabled(1, null, serviceId))
        assertFalse(KeepAliveInspector.isAccessibilityEnabled(1, "other/pkg/.Svc", serviceId))
        assertTrue(KeepAliveInspector.isAccessibilityEnabled(1, serviceId, serviceId))
        assertTrue(KeepAliveInspector.isAccessibilityEnabled(1, "a/b:${serviceId.uppercase()}", serviceId))
    }

    @Test
    fun settingsFallbackOrderKeepsChannelThenAppThenDetails() {
        assertEquals(
            listOf(
                Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS,
                Settings.ACTION_APP_NOTIFICATION_SETTINGS,
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            ),
            ServiceController.settingsFallbackOrder(),
        )
    }
}
