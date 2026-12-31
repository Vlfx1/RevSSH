package dev.revssh.android.adb

import dev.revssh.android.shizuku.AdbKeyCodec
import dev.revssh.android.shizuku.ShizukuAdbBridge
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.SocketException
import java.security.KeyPairGenerator
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger

class LocalAdbControllerTest {
    private class FakeBridge(
        var alive: Boolean = true,
        var granted: Boolean = true,
    ) : ShizukuAdbBridge {
        var requestCount = 0
        var binderProbeCount = 0
        var wifiTlsPortValue: Int = -1
        val allowCalls = mutableListOf<String>()
        var pairedResult: Boolean = true
        var flowItems: List<Boolean> = listOf(alive && granted)
        var liveFlow: Flow<Boolean>? = null

        override fun isBinderAlive(): Boolean {
            binderProbeCount++
            return alive
        }

        override fun hasPermission(): Boolean = granted

        override fun maybeRequestPermission() { requestCount++ }

        override suspend fun getWirelessTlsPort(): Int = wifiTlsPortValue

        override suspend fun allowDebugging(pubKeyB64: String) { allowCalls += pubKeyB64 }

        override suspend fun isPubKeyPaired(pubKeyB64: String): Boolean = pairedResult

        override suspend fun enableWifiTlsPort(): Int = wifiTlsPortValue

        override fun observeAlive(): Flow<Boolean> = liveFlow ?: flowOf(*flowItems.toTypedArray())
    }

    private class FakeChannel(
        private val log: MutableList<String>,
        private val handler: (String) -> AdbServiceResult,
    ) : AdbCommandChannel {
        var closed = false
        override fun callServiceBlocking(service: String, timeoutMs: Long): AdbServiceResult {
            log += service
            return handler(service)
        }
        override fun close() { closed = true }
    }

    private class FakeTransport : AdbLocalTransport {
        val serviceLog = mutableListOf<String>()
        val openedLegacy = mutableListOf<Int>()
        val openedStls = mutableListOf<Int>()
        val pkPromptPorts = mutableListOf<Int>()
        val pkPromptKeys = mutableListOf<String>()
        val ownPkPromptPorts = mutableListOf<Int>()

        var openLegacyImpl: (Int, Boolean) -> AdbCommandChannel = { _, _ -> throw IOException("no legacy") }
        var openStlsImpl: (Int) -> AdbCommandChannel = { throw IOException("no stls") }
        var pkPromptResult: Boolean = true
        var pkPromptInvokesBridgeAllow: Boolean = true
        var ownPkPromptImpl: suspend (Int, ShizukuAdbBridge) -> Boolean = { _, _ -> false }

        override fun openLegacy(port: Int, allowOwnKeyOffer: Boolean): AdbCommandChannel {
            openedLegacy += port
            assertFalse("controller must never use non-intrusive openLegacy with allowOwnKeyOffer=true", allowOwnKeyOffer)
            return openLegacyImpl(port, allowOwnKeyOffer)
        }

        override fun openStls(tlsPort: Int): AdbCommandChannel {
            openedStls += tlsPort
            return openStlsImpl(tlsPort)
        }

        override suspend fun authorizeViaPkPrompt(
            port: Int,
            pubKeyB64: String,
            bridge: ShizukuAdbBridge,
            timeoutMs: Long,
        ): Boolean {
            pkPromptPorts += port
            pkPromptKeys += pubKeyB64
            if (pkPromptInvokesBridgeAllow) bridge.allowDebugging(pubKeyB64)
            return pkPromptResult
        }

        override suspend fun authorizeOwnKeyViaPkPrompt(
            port: Int,
            bridge: ShizukuAdbBridge,
            timeoutMs: Long,
        ): Boolean {
            ownPkPromptPorts += port
            return ownPkPromptImpl(port, bridge)
        }
    }

    private class FakeStateStore(
        override var lastPort: Int = 5555,
        override var manualDisabled: Boolean = false,
    ) : AdbLocalStateStore

    private data class Ctx(
        val bridge: FakeBridge,
        val transport: FakeTransport,
        val store: FakeStateStore,
        val listening: MutableSet<Int>,
        val tlsPort: Int?,
        val controller: LocalAdbControllerImpl,
    )

    private fun ctx(
        alive: Boolean = true,
        granted: Boolean = true,
        initiallyListening: Set<Int> = setOf(5555),
        lastPort: Int = 5555,
        manualDisabled: Boolean = false,
        mdnsTlsPort: Int? = null,
        clockMs: () -> Long = { System.currentTimeMillis() },
        healthTick: Flow<Unit>? = null,
        userStopRecent: () -> Boolean = { false },
    ): Ctx {
        val bridge = FakeBridge(alive, granted)
        val transport = FakeTransport()
        val store = FakeStateStore(lastPort, manualDisabled)
        val listening = initiallyListening.toMutableSet()
        val controller = LocalAdbControllerImpl(
            bridge = bridge,
            transport = transport,
            stateStore = store,
            portProbe = { p -> listening.contains(p) },
            tlsPortResolver = TlsPortResolver { _ -> mdnsTlsPort },
            sleep = { _ -> /* no-op in unit tests */ },
            clockMs = clockMs,
            healthTickOverride = healthTick,
            isUserStopSignalRecent = userStopRecent,
        )
        return Ctx(bridge, transport, store, listening, mdnsTlsPort, controller)
    }

    private suspend fun drainTicks() {
        repeat(30) { yield() }
    }

    private fun okResult(text: String = "") =
        AdbServiceResult(text, cleanClose = true, eof = false, timeout = false, elapsedMs = 1)

    private fun dropResult() =
        AdbServiceResult("", cleanClose = false, eof = true, timeout = false, elapsedMs = 1, exceptionClass = "EOFException")

    private fun cloudPubB64(): String {
        val gen = KeyPairGenerator.getInstance("RSA")
        gen.initialize(2048)
        return AdbKeyCodec.androidPubB64FromRsaPublicKey(gen.generateKeyPair().public)
    }

    @Test
    fun probeStateMapsListeningPortEvenWhenShizukuIsGoneAndDistinguishesStates() = runBlocking {
        val c = ctx(alive = false, granted = false, initiallyListening = setOf(5555))
        val st = c.controller.probeState()
        assertTrue(st is AdbControlState.Ready)
        assertEquals(5555, (st as AdbControlState.Ready).tcpPort)
        assertTrue(st.listening)

        // Port closes while Shizuku is dead -> ShizukuUnavailable, NOT Disabled.
        c.listening.clear()
        assertTrue(c.controller.probeState() is AdbControlState.ShizukuUnavailable)

        // Port closed + Shizuku binder alive -> Ready(listening=false).
        c.bridge.alive = true
        c.bridge.granted = true
        val st2 = c.controller.probeState()
        assertTrue(st2 is AdbControlState.Ready && !(st2 as AdbControlState.Ready).listening)
    }

    @Test
    fun probeStateHonorsManualDisabledWhenPortClosed() = runBlocking {
        val c = ctx(manualDisabled = true, initiallyListening = emptySet())
        assertEquals(AdbControlState.Disabled, c.controller.probeState())
        // Even if Shizuku binder is dead, manualDisabled + non-listening yields Disabled first.
        c.bridge.alive = false
        assertEquals(AdbControlState.Disabled, c.controller.probeState())
    }

    @Test
    fun probeStateRequestsPermissionWhenBinderAliveWithoutGrant() = runBlocking {
        val c = ctx(alive = true, granted = false, initiallyListening = emptySet())
        assertTrue(c.controller.probeState() is AdbControlState.Ready)
        assertEquals(1, c.bridge.requestCount)
    }

    @Test
    fun enableTcpRejectsOutOfRangePortsFailClosedWithoutSideEffects() = runBlocking {
        val c = ctx()
        for (bad in listOf(0, -1, 1, 1023, 65536, 70000, Int.MAX_VALUE)) {
            assertTrue("port $bad must fail closed", c.controller.enableTcp(bad) is AdbControlResult.Failure)
        }
        assertTrue(c.transport.serviceLog.isEmpty())
        assertTrue(c.transport.openedLegacy.isEmpty())
        assertTrue(c.transport.openedStls.isEmpty())
        assertEquals(5555, c.store.lastPort)
        assertFalse(c.store.manualDisabled)
        assertEquals(0, c.bridge.binderProbeCount)
    }

    @Test
    fun enableTcpIsIdempotentWhenAlreadyListeningAvoidsRestartingAdbd() = runBlocking {
        val c = ctx(initiallyListening = setOf(5555), manualDisabled = true)
        c.transport.openLegacyImpl = { _, _ -> FakeChannel(c.transport.serviceLog) { okResult() } }
        assertEquals(AdbControlResult.Success, c.controller.enableTcp(5555))
        assertTrue("already listening on target port must not send tcpip: (avoids adbd restart)", c.transport.serviceLog.isEmpty())
        assertFalse(c.store.manualDisabled)
    }

    @Test
    fun enableTcpUsesExistingLocalLegacyAndToleratesEofAndSocketExceptionOnRestart() = runBlocking {
        // Variant A: callServiceBlocking throws SocketException during adbd restart.
        val c1 = ctx(initiallyListening = setOf(5555))
        c1.transport.openLegacyImpl = { _, _ ->
            FakeChannel(c1.transport.serviceLog) { svc ->
                if (svc == "tcpip:49152") {
                    c1.listening.remove(5555)
                    c1.listening.add(49152)
                    throw SocketException("Connection reset by peer while adbd restarts")
                }
                okResult()
            }
        }
        assertEquals(AdbControlResult.Success, c1.controller.enableTcp(49152))
        assertEquals(49152, c1.store.lastPort)
        assertFalse(c1.store.manualDisabled)
        assertTrue(c1.transport.serviceLog.contains("tcpip:49152"))

        // Variant B: clean-ish EOF result (cleanClose=false, eof=true) instead of throw.
        val c2 = ctx(initiallyListening = setOf(5555))
        c2.transport.openLegacyImpl = { _, _ ->
            FakeChannel(c2.transport.serviceLog) { svc ->
                if (svc == "tcpip:49153") {
                    c2.listening.remove(5555)
                    c2.listening.add(49153)
                    dropResult()
                } else {
                    okResult()
                }
            }
        }
        assertEquals(AdbControlResult.Success, c2.controller.enableTcp(49153))
        assertTrue(c2.listening.contains(49153))
    }

    @Test
    fun enableTcpUsesAStlsChannelResolvedByMdnsAndVerifiesListen() = runBlocking {
        val c = ctx(alive = false, granted = false, initiallyListening = emptySet(), mdnsTlsPort = 37123)
        c.transport.openStlsImpl = { tlsP ->
            assertEquals(37123, tlsP)
            FakeChannel(c.transport.serviceLog) { svc ->
                if (svc == "tcpip:49154") {
                    c.listening.add(49154)
                    dropResult()
                } else okResult()
            }
        }
        assertEquals(AdbControlResult.Success, c.controller.enableTcp(49154))
        assertEquals(listOf(37123), c.transport.openedStls)
        assertTrue(c.transport.serviceLog.contains("tcpip:49154"))
        assertFalse("Shizuku unavailable path via A_STLS must not request Shizuku permission", c.bridge.requestCount > 0)
    }

    @Test
    fun enableTcpAuthorizesOwnKeyViaPkPromptOverOpenLegacyWhenUnauthorized() = runBlocking {
        var ownAuthorized = false
        val c = ctx(alive = true, granted = true, initiallyListening = setOf(5555))
        c.transport.openLegacyImpl = { _, _ ->
            if (!ownAuthorized) throw LocalAdbAuthException("legacy signature not authorized")
            FakeChannel(c.transport.serviceLog) { okResult() }
        }
        c.transport.ownPkPromptImpl = { p, br ->
            assertEquals(5555, p)
            br.allowDebugging("SELF_KEY")
            ownAuthorized = true
            true
        }
        assertEquals(AdbControlResult.Success, c.controller.enableTcp(5555))
        assertEquals(listOf(5555), c.transport.ownPkPromptPorts)
        assertTrue("self-authorization path must NOT run cloud-key PK prompt", c.transport.pkPromptPorts.isEmpty())
        assertEquals(listOf("SELF_KEY"), c.bridge.allowCalls)
    }

    @Test
    fun enableTcpFailsWithBootstrapGuidanceWithoutFakeListeningWhenColdStartBlocked() = runBlocking {
        val c = ctx(alive = true, granted = true, initiallyListening = emptySet(), mdnsTlsPort = null)
        c.transport.openLegacyImpl = { _, _ -> throw IOException("closed") }
        c.transport.openStlsImpl = { throw IOException("closed") }
        val res = c.controller.enableTcp(5555)
        assertTrue(res is AdbControlResult.Failure)
        val detail = (res as AdbControlResult.Failure).detail
        assertTrue(detail.contains("USB"))
        assertFalse(c.store.manualDisabled)
        val after = c.controller.probeState()
        assertTrue(after is AdbControlState.Ready && !(after as AdbControlState.Ready).listening)
    }

    @Test
    fun disableTcpSendsUsbToleratesRestartDropAndSetsManualDisabled() = runBlocking {
        val c = ctx(initiallyListening = setOf(5555))
        c.transport.openLegacyImpl = { _, _ ->
            FakeChannel(c.transport.serviceLog) { svc ->
                if (svc == "usb:") {
                    c.listening.remove(5555)
                    throw SocketException("adbd restarting into USB transport")
                }
                okResult()
            }
        }
        assertEquals(AdbControlResult.Success, c.controller.disableTcp())
        assertEquals(listOf("usb:"), c.transport.serviceLog)
        assertTrue(c.store.manualDisabled)
        assertEquals(AdbControlState.Disabled, c.controller.probeState())

        // Re-enable clears manualDisabled via existing TLS path.
        c.transport.openStlsImpl = { _ ->
            FakeChannel(c.transport.serviceLog) { svc ->
                if (svc == "tcpip:5555") c.listening.add(5555)
                okResult()
            }
        }
        val cWithTls = ctx(initiallyListening = emptySet(), manualDisabled = true, mdnsTlsPort = 38000)
        cWithTls.transport.openStlsImpl = { _ ->
            FakeChannel(cWithTls.transport.serviceLog) { svc ->
                if (svc == "tcpip:5555") cWithTls.listening.add(5555)
                okResult()
            }
        }
        assertEquals(AdbControlResult.Success, cWithTls.controller.enableTcp(5555))
        assertFalse(cWithTls.store.manualDisabled)
    }

    @Test
    fun disableTcpFallsBackToStlsUsbWhenLegacyUnavailable() = runBlocking {
        val c = ctx(alive = false, granted = false, initiallyListening = setOf(5555), mdnsTlsPort = 38001)
        c.transport.openLegacyImpl = { _, _ -> throw LocalAdbAuthException("unauthorized") }
        c.transport.openStlsImpl = { _ ->
            FakeChannel(c.transport.serviceLog) { svc ->
                if (svc == "usb:") {
                    c.listening.clear()
                    dropResult()
                } else okResult()
            }
        }
        assertEquals(AdbControlResult.Success, c.controller.disableTcp())
        assertEquals(listOf("usb:"), c.transport.serviceLog)
        assertEquals(listOf(38001), c.transport.openedStls)
        assertTrue(c.store.manualDisabled)
    }

    @Test
    fun authorizeCloudKeyRejectsMalformedInputsWithZeroBridgeOrTransportCalls() = runBlocking {
        val valid = cloudPubB64()
        val badInputs = listOf(
            "", "   ", "abc", "$valid trailing", "ssh-rsa $valid",
            "${valid.take(80)}\n${valid.drop(80)}",
            valid.dropLast(1), valid.dropLast(1) + "A",
            Base64.getEncoder().encodeToString(ByteArray(512)),
        )
        for (bad in badInputs) {
            val c = ctx()
            val r = c.controller.authorizeCloudKey(bad)
            assertTrue("expected failure for malformed key len=${bad.length}", r is AdbControlResult.Failure)
            assertEquals(0, c.bridge.binderProbeCount)
            assertEquals(0, c.bridge.requestCount)
            assertTrue(c.bridge.allowCalls.isEmpty())
            assertTrue(c.transport.pkPromptPorts.isEmpty())
            assertTrue(c.transport.pkPromptKeys.isEmpty())
            assertTrue(c.transport.openedLegacy.isEmpty())
            assertTrue(c.transport.openedStls.isEmpty())
            assertTrue(c.transport.serviceLog.isEmpty())
        }
    }

    @Test
    fun authorizeCloudKeyUsesPublicKeyOnlyPkPromptAndBridgeAllowDebugging() = runBlocking {
        val cloud = cloudPubB64()
        val c = ctx(alive = true, granted = true, initiallyListening = setOf(5555))
        val r = c.controller.authorizeCloudKey("  $cloud\n")
        assertEquals(AdbControlResult.Success, r)
        assertEquals(listOf(5555), c.transport.pkPromptPorts)
        assertEquals(listOf(cloud), c.transport.pkPromptKeys)
        assertTrue("canonical pubB64 must be passed to IAdbManager allowDebugging", c.bridge.allowCalls.contains(cloud))
        assertEquals(cloud, c.bridge.allowCalls.last())
        assertEquals(700, cloud.length)
        assertFalse(cloud.contains(' ') || cloud.contains('\n'))
    }

    @Test
    fun authorizeCloudKeyFailsClosedWhenShizukuOrLegacyBootstrapUnavailable() = runBlocking {
        val cloud = cloudPubB64()
        val c1 = ctx(alive = false, granted = false, initiallyListening = setOf(5555))
        assertTrue(c1.controller.authorizeCloudKey(cloud) is AdbControlResult.Failure)
        assertTrue(c1.transport.pkPromptPorts.isEmpty())

        val c2 = ctx(alive = true, granted = false, initiallyListening = setOf(5555))
        assertTrue(c2.controller.authorizeCloudKey(cloud) is AdbControlResult.Failure)
        assertEquals(1, c2.bridge.requestCount)
        assertTrue(c2.transport.pkPromptPorts.isEmpty())

        // Shizuku alive+granted, but no local legacy port can be established -> fails cleanly.
        val c3 = ctx(alive = true, granted = true, initiallyListening = emptySet(), mdnsTlsPort = null)
        c3.transport.openLegacyImpl = { _, _ -> throw IOException("closed") }
        c3.transport.openStlsImpl = { throw IOException("closed") }
        assertTrue(c3.controller.authorizeCloudKey(cloud) is AdbControlResult.Failure)
        assertTrue(c3.transport.pkPromptPorts.isEmpty())

        // Timeout of PK prompt -> Failure, never fake Success.
        val c4 = ctx(alive = true, granted = true, initiallyListening = setOf(5555))
        c4.transport.pkPromptResult = false
        assertTrue(c4.controller.authorizeCloudKey(cloud) is AdbControlResult.Failure)
    }

    @Test
    fun authorizeCloudKeyManualDisabledFailsClosedWithZeroTcpAndZeroBridgeCalls() = runBlocking {
        val c = ctx(alive = true, granted = true, initiallyListening = emptySet(), manualDisabled = true)
        val r = c.controller.authorizeCloudKey(cloudPubB64())
        assertTrue(r is AdbControlResult.Failure)
        assertTrue("manualDisabled must never send tcpip: commands", c.transport.serviceLog.none { it.startsWith("tcpip:") })
        assertTrue(c.transport.serviceLog.isEmpty())
        assertTrue(c.transport.pkPromptPorts.isEmpty())
        assertTrue(c.transport.openedLegacy.isEmpty())
        assertTrue(c.transport.openedStls.isEmpty())
        assertTrue(c.bridge.allowCalls.isEmpty())
        assertEquals(0, c.bridge.binderProbeCount)
        assertTrue(c.store.manualDisabled)
        assertEquals(AdbControlState.Disabled, c.controller.probeState())
    }

    @Test
    fun authorizeCloudKeyNeverAutoOpensClosedTcpPort() = runBlocking {
        val c = ctx(alive = true, granted = true, initiallyListening = emptySet(), manualDisabled = false)
        c.transport.openLegacyImpl = { _, _ -> throw IOException("closed") }
        val r = c.controller.authorizeCloudKey(cloudPubB64())
        assertTrue(r is AdbControlResult.Failure)
        assertTrue("automatic pre-auth must never open TCP via tcpip:", c.transport.serviceLog.none { it.startsWith("tcpip:") })
        assertTrue(c.transport.pkPromptPorts.isEmpty())
        assertTrue(c.transport.openedStls.isEmpty())
        assertFalse(c.store.manualDisabled)
    }

    @Test
    fun enableTcpFailureKeepsManualDisabledAndLastPortUnchanged() = runBlocking {
        val c = ctx(alive = true, granted = true, initiallyListening = emptySet(), lastPort = 5555, manualDisabled = true, mdnsTlsPort = null)
        c.transport.openLegacyImpl = { _, _ -> throw LocalAdbAuthException("unauthorized") }
        c.transport.openStlsImpl = { throw IOException("no stls") }
        val r = c.controller.enableTcp(49180)
        assertTrue(r is AdbControlResult.Failure)
        assertTrue("failed enable must keep manualDisabled=true", c.store.manualDisabled)
        assertEquals("failed enable must keep prior lastPort", 5555, c.store.lastPort)
        assertEquals(AdbControlState.Disabled, c.controller.probeState())

        val c2 = ctx(alive = true, granted = true, initiallyListening = emptySet(), lastPort = 5555, manualDisabled = false)
        c2.transport.openLegacyImpl = { _, _ -> throw IOException("closed") }
        c2.transport.openStlsImpl = { throw IOException("closed") }
        assertTrue(c2.controller.enableTcp(49181) is AdbControlResult.Failure)
        assertFalse(c2.store.manualDisabled)
        assertEquals(5555, c2.store.lastPort)
    }

    @Test
    fun manualDisabledNeverEmitsFalseInHealthFlowEvenWithShizukuDeadAndBridgeFalseEvents() = runBlocking {
        val ticks = Channel<Unit>(Channel.UNLIMITED)
        val bridgeFlow = MutableSharedFlow<Boolean>(replay = 1)
        bridgeFlow.tryEmit(false)
        val c = ctx(alive = false, initiallyListening = emptySet(), manualDisabled = true, healthTick = ticks.receiveAsFlow())
        c.bridge.liveFlow = bridgeFlow

        val emitted = mutableListOf<Boolean>()
        val job = launch { c.controller.observeShizukuAlive().collect { emitted += it } }
        try {
            drainTicks()
            ticks.trySend(Unit)
            bridgeFlow.tryEmit(false)
            ticks.trySend(Unit)
            drainTicks()
            assertTrue("flow must emit healthy values under manualDisabled, got $emitted", emitted.isNotEmpty())
            assertTrue("manualDisabled must NEVER emit false, got $emitted", emitted.none { !it })
        } finally {
            job.cancel()
        }
    }

    @Test
    fun externalAdbTcpStopWhileShizukuAliveEmitsFalseAndRecoveryEmitsTrue() = runBlocking {
        val ticks = Channel<Unit>(Channel.UNLIMITED)
        val c = ctx(alive = true, initiallyListening = setOf(5555), manualDisabled = false, healthTick = ticks.receiveAsFlow())
        c.bridge.liveFlow = MutableSharedFlow<Boolean>(replay = 1).apply { tryEmit(true) }

        val emitted = mutableListOf<Boolean>()
        val job = launch { c.controller.observeShizukuAlive().collect { emitted += it } }
        try {
            drainTicks()
            assertTrue(emitted.isNotEmpty())
            assertTrue(emitted.all { it })

            // External actor stops adbd TCP; Shizuku stays alive and user did NOT disable via UI.
            c.listening.clear()
            assertTrue(c.bridge.alive)
            ticks.trySend(Unit)
            drainTicks()
            assertTrue("external TCP stop must emit false even when Shizuku alive, got $emitted", emitted.contains(false))
            assertEquals(false, emitted.last())

            // Recovery: port listening again -> emits true again.
            c.listening.add(5555)
            ticks.trySend(Unit)
            drainTicks()
            assertEquals(true, emitted.last())
            val falseIdx = emitted.indexOf(false)
            val lastTrueIdx = emitted.lastIndexOf(true)
            assertTrue(falseIdx in 0 until lastTrueIdx)
        } finally {
            job.cancel()
        }
    }

    @Test
    fun activeDisableAndEnableProduceZeroFalseHealthEmissionsEvenWhenShizukuDies() = runBlocking {
        // 1) Active disable: adbd restarts (port closes, Shizuku dies), manualDisabled committed -> 0 false forever.
        val ticks1 = Channel<Unit>(Channel.UNLIMITED)
        var vClock1 = 100_000L
        val c1 = ctx(alive = true, initiallyListening = setOf(5555), clockMs = { vClock1 }, healthTick = ticks1.receiveAsFlow())
        c1.bridge.liveFlow = MutableSharedFlow()
        c1.transport.openLegacyImpl = { _, _ ->
            FakeChannel(c1.transport.serviceLog) { svc ->
                if (svc == "usb:") {
                    c1.listening.clear()
                    c1.bridge.alive = false // Shizuku killed by adbd restart during disableTcp
                    throw SocketException("adbd restarting to usb")
                }
                okResult()
            }
        }
        val emitted1 = mutableListOf<Boolean>()
        val job1 = launch { c1.controller.observeShizukuAlive().collect { emitted1 += it } }
        try {
            drainTicks()
            ticks1.trySend(Unit) // tick inside active operation window
            drainTicks()
            assertEquals(AdbControlResult.Success, c1.controller.disableTcp())
            ticks1.trySend(Unit)
            drainTicks()
            vClock1 += 60_000L // past 30s self-op suppression; manualDisabled=true still suppresses
            ticks1.trySend(Unit)
            drainTicks()
            assertTrue("active disable must produce zero false alerts, got $emitted1", emitted1.none { !it })
            assertTrue(c1.store.manualDisabled)
        } finally {
            job1.cancel()
        }

        // 2) Active enable: restart kills Shizuku, port becomes listening on target port -> 0 false even past window.
        val ticks2 = Channel<Unit>(Channel.UNLIMITED)
        var vClock2 = 50_000L
        val c2 = ctx(alive = true, initiallyListening = setOf(5555), clockMs = { vClock2 }, healthTick = ticks2.receiveAsFlow())
        c2.bridge.liveFlow = MutableSharedFlow()
        c2.transport.openLegacyImpl = { _, _ ->
            FakeChannel(c2.transport.serviceLog) { svc ->
                if (svc == "tcpip:49190") {
                    c2.listening.remove(5555)
                    c2.bridge.alive = false // Shizuku dies on adbd restart
                    c2.listening.add(49190) // adbd finishes restart listening on 49190
                    dropResult()
                } else okResult()
            }
        }
        val emitted2 = mutableListOf<Boolean>()
        val job2 = launch { c2.controller.observeShizukuAlive().collect { emitted2 += it } }
        try {
            drainTicks()
            assertEquals(AdbControlResult.Success, c2.controller.enableTcp(49190))
            ticks2.trySend(Unit)
            drainTicks()
            vClock2 += 60_000L // past self-op suppression window, Shizuku still dead
            ticks2.trySend(Unit)
            drainTicks()
            assertFalse(c2.store.manualDisabled)
            assertEquals(49190, c2.store.lastPort)
            assertTrue("port listening normally despite Shizuku exit must not emit false, got $emitted2", emitted2.none { !it })

            // Also verify mid-restart suppression predicate while port transiently closed.
            c2.controller.markSelfOperation()
            c2.listening.clear()
            assertTrue(c2.controller.isInSelfOperationWindow())
            assertTrue(c2.controller.evaluateCompositeHealth())
        } finally {
            job2.cancel()
        }
    }

    @Test
    fun recentUserStopSignalSuppressesHealthFalseEvenOutsideLocalSelfOpWindow() = runBlocking {
        var userStop = true
        val ticks = Channel<Unit>(Channel.UNLIMITED)
        val c = ctx(alive = false, initiallyListening = emptySet(), manualDisabled = false, healthTick = ticks.receiveAsFlow(), userStopRecent = { userStop })
        c.bridge.liveFlow = MutableSharedFlow()
        val emitted = mutableListOf<Boolean>()
        val job = launch { c.controller.observeShizukuAlive().collect { emitted += it } }
        try {
            ticks.trySend(Unit)
            drainTicks()
            assertTrue(emitted.none { !it })
            userStop = false
            ticks.trySend(Unit)
            drainTicks()
            assertTrue(emitted.contains(false))
        } finally {
            job.cancel()
        }
    }

    @Test
    fun shizukuExternalStopAfterSelfOpRecoveryWhilePortListeningEmitsFalse() = runBlocking {
        val ticks = Channel<Unit>(Channel.UNLIMITED)
        val bridgeFlow = MutableSharedFlow<Boolean>(replay = 1).apply { tryEmit(true) }
        var vClock = 10_000L
        val c = ctx(alive = true, granted = true, initiallyListening = setOf(5555), clockMs = { vClock }, healthTick = ticks.receiveAsFlow())
        c.bridge.liveFlow = bridgeFlow

        val emitted = mutableListOf<Boolean>()
        val job = launch { c.controller.observeShizukuAlive().collect { emitted += it } }
        try {
            drainTicks()
            assertTrue(emitted.all { it })

            // Self-op restart kills Shizuku while port recovers listening -> latches shizukuLostBySelfOp, 0 false.
            c.controller.markSelfOperation()
            c.bridge.alive = false
            bridgeFlow.tryEmit(false)
            ticks.trySend(Unit)
            drainTicks()
            vClock += 40_000L // past self-op suppression window, still port listening + self-op lost Shizuku
            ticks.trySend(Unit)
            drainTicks()
            assertTrue("self-op Shizuku loss with port listening must stay healthy, got $emitted", emitted.all { it })

            // User externally reactivates Shizuku -> usable again -> clears shizukuLostBySelfOp latch.
            c.bridge.alive = true
            c.bridge.granted = true
            bridgeFlow.tryEmit(true)
            ticks.trySend(Unit)
            drainTicks()
            assertEquals(true, emitted.last())
            val healthyCountBeforeExternalStop = emitted.size

            // Now external party stops Shizuku again (NOT our self-op) while port still listening -> MUST emit false.
            c.bridge.alive = false
            bridgeFlow.tryEmit(false)
            ticks.trySend(Unit)
            drainTicks()
            val tail = emitted.drop(healthyCountBeforeExternalStop)
            assertTrue("external Shizuku stop after recovery with port listening must emit false, got $emitted", tail.contains(false))
            assertEquals(false, emitted.last())
        } finally {
            job.cancel()
        }
    }

    @Test
    fun shizukuPermissionRevokedEmitsFalseInBothListeningAndClosedStates() = runBlocking {
        // State A: port listening, binder alive but permission revoked -> false.
        val ticksA = Channel<Unit>(Channel.UNLIMITED)
        val bridgeFlowA = MutableSharedFlow<Boolean>(replay = 1).apply { tryEmit(true) }
        val cA = ctx(alive = true, granted = true, initiallyListening = setOf(5555), healthTick = ticksA.receiveAsFlow())
        cA.bridge.liveFlow = bridgeFlowA
        val emittedA = mutableListOf<Boolean>()
        val jobA = launch { cA.controller.observeShizukuAlive().collect { emittedA += it } }
        try {
            drainTicks()
            val n0 = emittedA.size
            assertTrue(cA.bridge.isBinderAlive())
            cA.bridge.granted = false
            bridgeFlowA.tryEmit(false)
            ticksA.trySend(Unit)
            drainTicks()
            assertTrue("permission revocation with listening port must emit false, got $emittedA", emittedA.drop(n0).contains(false))
            assertEquals(false, emittedA.last())
            assertFalse(cA.controller.evaluateCompositeHealth())
        } finally {
            jobA.cancel()
        }

        // State B: port NOT listening (never expected listening), binder alive but permission revoked -> false.
        val ticksB = Channel<Unit>(Channel.UNLIMITED)
        val bridgeFlowB = MutableSharedFlow<Boolean>(replay = 1).apply { tryEmit(true) }
        val cB = ctx(alive = true, granted = true, initiallyListening = emptySet(), manualDisabled = false, healthTick = ticksB.receiveAsFlow())
        cB.bridge.liveFlow = bridgeFlowB
        val emittedB = mutableListOf<Boolean>()
        val jobB = launch { cB.controller.observeShizukuAlive().collect { emittedB += it } }
        try {
            drainTicks()
            assertTrue(emittedB.all { it })
            val n1 = emittedB.size
            cB.bridge.granted = false
            bridgeFlowB.tryEmit(false)
            ticksB.trySend(Unit)
            drainTicks()
            assertTrue("permission revocation with closed port must emit false, got $emittedB", emittedB.drop(n1).contains(false))
            assertEquals(false, emittedB.last())
        } finally {
            jobB.cancel()
        }
    }

    @Test
    fun activeEnableTcpKillingShizukuWhilePortListeningKeepsZeroFalse() = runBlocking {
        val ticks = Channel<Unit>(Channel.UNLIMITED)
        var vClock = 50_000L
        val c = ctx(alive = true, granted = true, initiallyListening = setOf(5555), clockMs = { vClock }, healthTick = ticks.receiveAsFlow())
        val bridgeFlow = MutableSharedFlow<Boolean>(extraBufferCapacity = 8)
        c.bridge.liveFlow = bridgeFlow
        c.transport.openLegacyImpl = { _, _ ->
            FakeChannel(c.transport.serviceLog) { svc ->
                if (svc == "tcpip:49195") {
                    c.listening.remove(5555)
                    c.bridge.alive = false
                    bridgeFlow.tryEmit(false)
                    c.listening.add(49195)
                    dropResult()
                } else okResult()
            }
        }
        val emitted = mutableListOf<Boolean>()
        val job = launch { c.controller.observeShizukuAlive().collect { emitted += it } }
        try {
            drainTicks()
            assertEquals(AdbControlResult.Success, c.controller.enableTcp(49195))
            bridgeFlow.tryEmit(false)
            ticks.trySend(Unit)
            drainTicks()
            vClock += 60_000L // well past suppression window, Shizuku still dead, port 49195 listening
            ticks.trySend(Unit)
            drainTicks()
            assertTrue("active enableTcp self-op Shizuku exit with listening port must have 0 false, got $emitted", emitted.isNotEmpty() && emitted.none { !it })
        } finally {
            job.cancel()
        }
    }

    @Test
    fun shizukuUsableMatrixRequiresBothBinderAndPermission() {
        val c = ctx(alive = true, granted = true, initiallyListening = setOf(5555))
        assertTrue(c.bridge.isBinderAlive() && c.bridge.hasPermission())
        assertTrue(c.controller.evaluateCompositeHealth())
        c.bridge.granted = false
        assertFalse(c.controller.evaluateCompositeHealth())
        c.listening.clear()
        assertFalse(c.controller.evaluateCompositeHealth())
        c.bridge.granted = true
        c.bridge.alive = false
        c.listening.add(5555)
        assertFalse(c.controller.evaluateCompositeHealth())
        c.bridge.alive = true
        c.bridge.granted = true
        assertTrue(c.controller.evaluateCompositeHealth())
        c.bridge.alive = false
        assertFalse(c.controller.evaluateCompositeHealth())
    }

    @Test
    fun repeatedEnableAttemptsAreSerializedByCallerAndStable() = runBlocking {
        val calls = AtomicInteger(0)
        val c = ctx(initiallyListening = setOf(5555))
        c.transport.openLegacyImpl = { _, _ ->
            FakeChannel(c.transport.serviceLog) { calls.incrementAndGet(); okResult() }
        }
        repeat(3) { assertEquals(AdbControlResult.Success, c.controller.enableTcp(5555)) }
        assertEquals(0, calls.get())
    }
}
