package dev.revssh.android.tunnel

import dev.revssh.android.crypto.DeviceIdentity
import dev.revssh.android.crypto.OpenSshEd25519
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator

class TunnelStateMachineTest {
    private class VirtualEnv {
        var vNow = 0L
        var epoch = 0L
        val clock: () -> Long = { vNow }
        val sleep: suspend (Long) -> Unit = { ms -> vNow += ms }
        val networkEpoch = object : NetworkEpochSource {
            override fun currentEpoch(): Long = epoch
        }
    }

    private class FakeTunnelConnection(
        val name: String,
        private val bindFallbackSlotHost: String = "127.0.1.20",
    ) : TunnelConnection {
        var running = true
        var isAuthenticatedFlag = true // Decoy field: engine must NEVER read this.
        var closedCount = 0
        val execCalls = mutableListOf<String>()
        val bindCalls = mutableListOf<String>()
        var execHandler: (String) -> ExecOutcome = { ExecOutcome(0, "", "") }
        var bindHandler: (String, Int, Int) -> ForwardBindOutcome = { h, p, _ -> ForwardBindOutcome(true, h, p) }

        override val isRunning: Boolean get() = running

        override suspend fun execNoPty(command: String, timeoutMs: Long): ExecOutcome {
            execCalls += command
            return execHandler(command)
        }

        override suspend fun bindSlotForward(slotHost: String, slotPort: Int, adbPort: Int): ForwardBindOutcome {
            bindCalls += "$slotHost:$slotPort->$adbPort"
            return bindHandler(slotHost, slotPort, adbPort)
        }

        override fun close() {
            closedCount++
            running = false
        }
    }

    private class ScriptedFactory(private val fixture: Pair<DeviceIdentity, DeviceIdentity>) : TunnelConnectionFactory {
        data class Call(val keyKind: String, val timeMs: Long, val index: Int)

        val env = VirtualEnv()
        val calls = mutableListOf<Call>()
        val created = mutableListOf<FakeTunnelConnection>()
        var fleetConnectHandler: () -> TunnelConnectResult = {
            TunnelConnectResult.Failure("unexpected fleet connect in test")
        }
        var deviceConnectHandler: (Int) -> TunnelConnectResult = {
            TunnelConnectResult.AuthDenied("denied")
        }
        private var deviceCounter = 0

        override suspend fun connect(
            host: String,
            port: Int,
            user: String,
            privateKeyOpenSsh: String,
            expectedHostWire51: ByteArray,
        ): TunnelConnectResult {
            val kind = if (privateKeyOpenSsh == fixture.first.privateKeyOpenSsh) "fleet" else "device"
            val rec = Call(kind, env.vNow, calls.size)
            calls.add(rec)
            return if (kind == "fleet") {
                fleetConnectHandler()
            } else {
                deviceCounter++
                val r = deviceConnectHandler(deviceCounter)
                if (r is TunnelConnectResult.Connected && !created.contains(r.connection)) {
                    // caller tracks sessions separately
                }
                r
            }
        }
    }

    private data class Fixture(
        val fleet: DeviceIdentity,
        val device: DeviceIdentity,
        val hostWire: ByteArray,
        val config: TunnelConfig,
    )

    private fun makeFixture(): Fixture {
        val fleet = OpenSshEd25519.generateIdentity()
        val device = OpenSshEd25519.generateIdentity()
        val bc = BouncyCastleSupport.ensureInstalled()
        val hostKey = KeyPairGenerator.getInstance("Ed25519", bc).generateKeyPair()
        val hostWire = Ed25519KeyWire.wire51Of(hostKey.public)!!
        val hostB64 = SshEd25519WireBase64(hostWire)
        val knownHosts = "host.example ssh-ed25519 $hostB64"
        val config = TunnelConfig(
            host = "host.example",
            port = 22,
            user = "tunnel-r",
            knownHosts = knownHosts,
            fleetKey = fleet.privateKeyOpenSsh,
            adbPort = 5555,
            cloudAdbPubkey = null,
            devicePrivateKeyOpenSsh = device.privateKeyOpenSsh,
            deviceFingerprint = device.fingerprint,
        )
        return Fixture(fleet, device, hostWire, config)
    }

    private fun SshEd25519WireBase64(wire: ByteArray): String =
        java.util.Base64.getEncoder().encodeToString(wire)

    private class InMemorySlotStore : TunnelSlotStore {
        var value: String? = null
        val writes = mutableListOf<String>()
        override fun read(): String? = value
        override fun write(slotAddr: String) { value = slotAddr; writes += slotAddr }
        override fun clear() { value = null }
    }

    private class EngineHarness(
        val fx: Fixture,
        val factory: ScriptedFactory,
        val env: VirtualEnv,
        val store: InMemorySlotStore,
        val engine: SshjTunnelEngine,
    )

    private fun harness(
        fx: Fixture,
        extraSleepHook: ((Long) -> Unit)? = null,
    ): EngineHarness {
        val factory = ScriptedFactory(fx.fleet to fx.device)
        val env = factory.env
        val store = InMemorySlotStore()
        val engine = SshjTunnelEngine(
            config = fx.config,
            connectionFactory = factory,
            slotStore = store,
            networkEpoch = env.networkEpoch,
            sleep = { ms ->
                env.vNow += ms
                extraSleepHook?.invoke(ms)
            },
            clockMs = env.clock,
            jitterUnit = { 0.5 },
        )
        return EngineHarness(fx, factory, env, store, engine)
    }

    private suspend fun spinUntil(maxSteps: Int = 50_000, condition: () -> Boolean) {
        var steps = 0
        while (!condition() && steps < maxSteps) {
            yield()
            steps++
        }
    }

    @Test
    fun enrollSendsExactProtocolCommandWith68CharKeyAndReturnsPending() = runBlocking {
        val fx = makeFixture()
        val h = harness(fx)
        val session = FakeTunnelConnection("fleet1")
        session.execHandler = { ExecOutcome(0, "PENDING ${fx.device.fingerprint}\n", "") }
        h.factory.fleetConnectHandler = { TunnelConnectResult.Connected(session) }

        val st = h.engine.enroll()
        assertEquals(TunnelState.PendingApproval(fx.device.fingerprint), st)

        val cmd = session.execCalls.single()
        val tokens = cmd.split(" ")
        assertEquals(3, tokens.size)
        assertEquals("enroll", tokens[0])
        assertEquals("ssh-ed25519", tokens[1])
        assertEquals(68, tokens[2].length)
        assertEquals(fx.device.publicKeyWireBase64, tokens[2])
        assertEquals("enroll ssh-ed25519 ${fx.device.publicKeyWireBase64}", cmd)
        assertEquals(1, session.closedCount)
    }

    @Test
    fun enrollFailsClosedOnFingerprintMismatchOrBadDeviceKey() = runBlocking {
        val fx = makeFixture()
        val h = harness(fx)
        val session = FakeTunnelConnection("fleet1")
        session.execHandler = {
            ExecOutcome(0, "PENDING SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n", "")
        }
        h.factory.fleetConnectHandler = { TunnelConnectResult.Connected(session) }
        val st = h.engine.enroll()
        assertTrue(st is TunnelState.Error)

        val badCfg = fx.config.copy(devicePrivateKeyOpenSsh = "garbage key")
        val h2 = harness(fx.copy(config = badCfg))
        val st2 = h2.engine.enroll()
        assertTrue(st2 is TunnelState.Error)
        assertTrue(h2.factory.calls.isEmpty())
    }

    @Test
    fun hostKeyMismatchOnSlotLookupIsTerminalWithZeroRetryOver30s() = runBlocking {
        val fx = makeFixture()
        val h = harness(fx)
        h.factory.deviceConnectHandler = { TunnelConnectResult.HostKeyMismatch("host key mismatch") }

        withTimeout(2_000L) {
            h.engine.runLoop()
        }
        assertTrue(h.engine.stateFlow.value is TunnelState.HostKeyMismatch)
        val afterFirst = h.factory.calls.size
        assertEquals(1, afterFirst)
        // Engine loop has completed: even advancing virtual/real clock triggers 0 retries.
        h.env.vNow += 120_000L
        delay(100L)
        assertEquals(afterFirst, h.factory.calls.size)
    }

    @Test
    fun hostKeyMismatchOnTunnelConnectIsAlsoTerminalWithZeroRetry() = runBlocking {
        val fx = makeFixture()
        val h = harness(fx)
        var callIdx = 0
        h.factory.deviceConnectHandler = { idx ->
            if (idx == 1) {
                FakeTunnelConnection("slotLookup").let { c ->
                    c.execHandler = { ExecOutcome(0, "127.0.1.9:2222\n", "") }
                    callIdx++
                    TunnelConnectResult.Connected(c)
                }
            } else {
                TunnelConnectResult.HostKeyMismatch("host key mismatch")
            }
        }
        withTimeout(2_000L) { h.engine.runLoop() }
        assertTrue(h.engine.stateFlow.value is TunnelState.HostKeyMismatch)
        val count = h.factory.calls.size
        delay(100L)
        assertEquals(count, h.factory.calls.size)
        assertEquals(2, count)
    }

    @Test
    fun keyIsBlacklistedStopsAllRetriesImmediately() = runBlocking {
        val fx = makeFixture()
        val h = harness(fx)
        h.factory.deviceConnectHandler = { TunnelConnectResult.AuthDenied("publickey denied") }
        val fleetSession = FakeTunnelConnection("fleetEnroll")
        fleetSession.execHandler = { ExecOutcome(1, "", "key is blacklisted") }
        h.factory.fleetConnectHandler = { TunnelConnectResult.Connected(fleetSession) }

        withTimeout(2_000L) { h.engine.runLoop() }
        val state = h.engine.stateFlow.value
        assertTrue(state is TunnelState.Blacklisted)
        assertTrue((state as TunnelState.Blacklisted).detail.contains("key is blacklisted"))
        val fleetCalls = h.factory.calls.count { it.keyKind == "fleet" }
        assertEquals(1, fleetCalls)
        delay(100L)
        assertEquals(1, h.factory.calls.count { it.keyKind == "fleet" })
    }

    @Test
    fun rateLimitUsesLongBackoffOver60Seconds() = runBlocking {
        val fx = makeFixture()
        val h = harness(fx)
        h.factory.deviceConnectHandler = { TunnelConnectResult.AuthDenied("denied") }
        val enrollTimes = mutableListOf<Long>()
        h.factory.fleetConnectHandler = {
            val s = FakeTunnelConnection("fleet-${enrollTimes.size}")
            s.execHandler = {
                enrollTimes.add(h.env.vNow)
                ExecOutcome(1, "", "enrollment rate limit exceeded")
            }
            TunnelConnectResult.Connected(s)
        }

        val job = launch { h.engine.runLoop() }
        try {
            spinUntil(200_000) { enrollTimes.size >= 2 }
            assertTrue("expected >=2 enroll attempts, got ${enrollTimes.size}", enrollTimes.size >= 2)
            assertTrue("rate limit backoff must be >=60s, was ${enrollTimes[1] - enrollTimes[0]}",
                enrollTimes[1] - enrollTimes[0] >= 60_000L)
            assertTrue(SshjTunnelEngine.RATE_LIMIT_BACKOFF_MS >= 60_000L)
        } finally {
            h.engine.stop()
            withTimeout(1_000L) { job.join() }
        }
    }

    @Test
    fun pendingApprovalPollsJitteredBackoffAndAutoConnectsWellWithin60s() = runBlocking {
        val fx = makeFixture()
        val h = harness(fx)
        val slot = "127.0.1.33:2222"
        val approvedSlotSession = FakeTunnelConnection("slotOk")
        val tunnelS = FakeTunnelConnection("tunnel")
        tunnelS.bindHandler = { hst, p, _ -> ForwardBindOutcome(true, hst, p) }

        h.factory.deviceConnectHandler = { idx ->
            when (idx) {
                // 1: initial get-slot denied -> enroll; 2,3: pending polls denied; 4: approved slot; >=5: tunnel
                1, 2, 3 -> TunnelConnectResult.AuthDenied("publickey denied")
                4 -> TunnelConnectResult.Connected(approvedSlotSession)
                else -> TunnelConnectResult.Connected(tunnelS)
            }
        }
        approvedSlotSession.execHandler = { ExecOutcome(0, "$slot\n", "") }
        val fleetS = FakeTunnelConnection("fleet")
        fleetS.execHandler = { ExecOutcome(0, "PENDING ${fx.device.fingerprint}\n", "") }
        h.factory.fleetConnectHandler = { TunnelConnectResult.Connected(fleetS) }
        val states = mutableListOf<TunnelState>()
        val job = launch { h.engine.runLoop() }
        val collector = launch { h.engine.stateFlow.collect { states.add(it) } }
        try {
            spinUntil(200_000) { h.engine.stateFlow.value is TunnelState.Connected }
            assertEquals(TunnelState.Connected(slot), h.engine.stateFlow.value)
            assertEquals(slot, h.store.read())
            assertTrue("virtual time from start to Connected must be <60s, got ${h.env.vNow}", h.env.vNow < 60_000L)
            // PendingApproval appeared before Connecting/Connected, never early Connected
            val pendingIdx = states.indexOfFirst { it is TunnelState.PendingApproval }
            assertTrue(pendingIdx >= 0)
            assertTrue(states.take(pendingIdx).none { it is TunnelState.Connected })
        } finally {
            collector.cancel()
            h.engine.stop()
            withTimeout(1_000L) { job.join() }
        }
    }

    @Test
    fun bindConflictRetriesWith3To5sBackoffAndRefreshesGetSlotWithoutFakeConnected() = runBlocking {
        val fx = makeFixture()
        val h = harness(fx)
        val slot = "127.0.1.20:2222"
        val tunnelS = FakeTunnelConnection("tunnel")
        val roles = ArrayDeque(listOf("getSlot", "tunnel"))
        var idxCounter = 0
        h.factory.deviceConnectHandler = { _ ->
            idxCounter++
            val role = if (roles.isNotEmpty()) roles.removeFirst() else "tunnel"
            when (role) {
                "getSlot" -> {
                    val s = FakeTunnelConnection("slotQ$idxCounter")
                    s.execHandler = { ExecOutcome(0, "$slot\n", "") }
                    TunnelConnectResult.Connected(s)
                }
                else -> TunnelConnectResult.Connected(tunnelS)
            }
        }

        val bindTimes = mutableListOf<Long>()
        var bindCount = 0
        val stateAtBind = mutableListOf<TunnelState>()
        tunnelS.bindHandler = { hst, p, _ ->
            bindCount++
            bindTimes.add(h.env.vNow)
            stateAtBind.add(h.engine.stateFlow.value)
            if (bindCount < 4) ForwardBindOutcome(false, errorClass = "ConnectionException", errorDetail = "administratively prohibited")
            else ForwardBindOutcome(true, hst, p)
        }
        tunnelS.execHandler = { cmd ->
            if (cmd == "get-slot") ExecOutcome(0, "$slot\n", "") else ExecOutcome(1, "", "unexpected")
        }

        val job = launch { h.engine.runLoop() }
        try {
            spinUntil(300_000) { h.engine.stateFlow.value is TunnelState.Connected }
            assertEquals(TunnelState.Connected(slot), h.engine.stateFlow.value)
            assertEquals(4, bindCount)
            assertTrue("bind must never report Connected while bind failing", stateAtBind.take(3).none { it is TunnelState.Connected })
            assertTrue(stateAtBind.all { it is TunnelState.Connecting })
            // Delays between bind attempts must be 3..5s (deterministic jitter=0.5 -> 4s)
            for (i in 1 until bindTimes.size) {
                val delta = bindTimes[i] - bindTimes[i - 1]
                assertTrue("bind retry delay out of 3-5s range: $delta", delta in 3_000L..5_000L)
            }
            assertTrue("bind retry must refresh get-slot on session",
                tunnelS.execCalls.count { it == "get-slot" } >= 3)
            assertTrue(SshjTunnelEngine.BIND_RETRY_WINDOW_MS >= 60_000L)
            assertTrue(SshjTunnelEngine.BIND_RETRY_MIN_DELAY_MS >= 3_000L && SshjTunnelEngine.BIND_RETRY_MAX_DELAY_MS <= 5_000L)
        } finally {
            h.engine.stop()
            withTimeout(1_000L) { job.join() }
        }
    }

    @Test
    fun persistentBindConflictNeverMarksConnectedAcross65SecondWindow() = runBlocking {
        val fx = makeFixture()
        val h = harness(fx)
        val slot = "127.0.1.22:2222"
        val tunnelS = FakeTunnelConnection("tunnel")
        tunnelS.bindHandler = { _, _, _ -> ForwardBindOutcome(false, errorClass = "ConnectionException") }
        tunnelS.execHandler = { ExecOutcome(0, "$slot\n", "") }

        val roles = ArrayDeque(listOf("getSlot", "tunnel"))
        var fallbackCounter = 0
        h.factory.deviceConnectHandler = { _ ->
            val role = if (roles.isNotEmpty()) roles.removeFirst() else "tunnel"
            if (role == "getSlot") {
                val s = FakeTunnelConnection("slotQ")
                s.execHandler = { ExecOutcome(0, "$slot\n", "") }
                TunnelConnectResult.Connected(s)
            } else {
                fallbackCounter++
                if (fallbackCounter == 1) {
                    TunnelConnectResult.Connected(tunnelS)
                } else {
                    val fresh = FakeTunnelConnection("tunnelN$fallbackCounter")
                    fresh.bindHandler = { _, _, _ -> ForwardBindOutcome(false, errorClass = "ConnectionException") }
                    fresh.execHandler = { ExecOutcome(0, "$slot\n", "") }
                    TunnelConnectResult.Connected(fresh)
                }
            }
        }
        val states = mutableListOf<TunnelState>()
        val collector = launch { h.engine.stateFlow.collect { states.add(it) } }
        val job = launch { h.engine.runLoop() }
        try {
            spinUntil(500_000) { h.env.vNow >= 70_000L }
            assertTrue("virtual clock should exceed 65s window, got ${h.env.vNow}", h.env.vNow >= 65_000L)
            assertTrue("bind never succeeded, Connected must NEVER be emitted: $states", states.none { it is TunnelState.Connected })
            assertTrue(tunnelS.bindCalls.size >= 5)
        } finally {
            collector.cancel()
            h.engine.stop()
            withTimeout(1_000L) { job.join() }
        }
    }

    @Test
    fun keepAliveTransportStopTriggersReconnectEvenIfAuthFlagStaysTrue() = runBlocking {
        val fx = makeFixture()
        val h = harness(fx)
        val slot = "127.0.1.25:2222"
        val s1 = FakeTunnelConnection("tunnel1")
        val s2 = FakeTunnelConnection("tunnel2")
        s1.bindHandler = { hst, p, _ -> ForwardBindOutcome(true, hst, p) }
        s2.bindHandler = { hst, p, _ -> ForwardBindOutcome(true, hst, p) }
        val tunnelQueue = ArrayDeque(listOf("slot", "t1", "slot", "t2"))
        h.factory.deviceConnectHandler = { _ ->
            val tag = if (tunnelQueue.isNotEmpty()) tunnelQueue.removeFirst() else "t2"
            when (tag) {
                "slot" -> {
                    val l = FakeTunnelConnection("slotLookup")
                    l.execHandler = { ExecOutcome(0, "$slot\n", "") }
                    TunnelConnectResult.Connected(l)
                }
                "t1" -> TunnelConnectResult.Connected(s1)
                else -> TunnelConnectResult.Connected(s2)
            }
        }
        val connectedStates = mutableListOf<TunnelState.Connected>()
        val collector = launch {
            h.engine.stateFlow.collect { st -> if (st is TunnelState.Connected) connectedStates.add(st) }
        }
        val job = launch { h.engine.runLoop() }
        try {
            spinUntil(100_000) { connectedStates.isNotEmpty() }
            assertTrue(connectedStates.isNotEmpty())
            val connectedAt = h.env.vNow
            // Simulate keepalive detection of silent blackhole: transport stops running, auth flag stays true.
            assertTrue(s1.isAuthenticatedFlag)
            s1.running = false
            spinUntil(200_000) { connectedStates.size >= 2 }
            assertEquals(2, connectedStates.size)
            assertTrue("reconnect after transport death should be <60s, got ${h.env.vNow - connectedAt}",
                h.env.vNow - connectedAt < 60_000L)
            assertTrue(s1.closedCount >= 1)
        } finally {
            collector.cancel()
            h.engine.stop()
            withTimeout(1_000L) { job.join() }
        }
    }

    @Test
    fun networkEpochChangeInterruptsReconnectBackoffImmediately() = runBlocking {
        val fx = makeFixture()
        var triggeredEpochChange = false
        lateinit var h2: EngineHarness
        h2 = harness(fx, extraSleepHook = {
            if (!triggeredEpochChange) {
                triggeredEpochChange = true
                h2.env.epoch += 1L // Simulate ConnectivityManager.NetworkCallback during sleep.
            }
        })
        h2.factory.deviceConnectHandler = { TunnelConnectResult.Failure("network unreachable") }
        val job = launch { h2.engine.runLoop() }
        try {
            spinUntil(100_000) { h2.factory.calls.size >= 2 }
            assertTrue(h2.factory.calls.size >= 2)
            val t0 = h2.factory.calls[0].timeMs
            val t1 = h2.factory.calls[1].timeMs
            assertTrue("network epoch change should interrupt backoff within one 250ms slice, delta=${t1 - t0}",
                t1 - t0 <= SshjTunnelEngine.SLEEP_SLICE_MS)
        } finally {
            h2.engine.stop()
            withTimeout(1_000L) { job.join() }
        }
    }

    @Test
    fun enrollOutputClassifierRedAnchors() {
        val id = OpenSshEd25519.generateIdentity()
        val fp = id.fingerprint
        val ok = EnrollOutputClassifier.classify(ExecOutcome(0, "PENDING $fp\n", ""), fp)
        assertEquals(EnrollDecision.Pending(fp), ok)

        assertTrue(EnrollOutputClassifier.classify(ExecOutcome(1, "", "key is blacklisted"), fp) is EnrollDecision.Blacklisted)
        assertTrue(EnrollOutputClassifier.classify(ExecOutcome(1, "", "enrollment rate limit exceeded"), fp) is EnrollDecision.RateLimited)
        assertTrue(EnrollOutputClassifier.classify(ExecOutcome(1, "", "pending capacity limit reached"), fp) is EnrollDecision.RateLimited)
        assertTrue(EnrollOutputClassifier.classify(ExecOutcome(0, "PENDING $fp\nEXTRA\n", ""), fp) is EnrollDecision.Rejected)
        assertTrue(EnrollOutputClassifier.classify(ExecOutcome(1, "", "denied"), fp) is EnrollDecision.Rejected)
        assertTrue(EnrollOutputClassifier.classify(ExecOutcome(null, "", "", timedOut = true), fp) is EnrollDecision.Rejected)
    }
}
