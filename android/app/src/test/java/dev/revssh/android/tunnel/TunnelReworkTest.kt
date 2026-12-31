package dev.revssh.android.tunnel

import dev.revssh.android.crypto.OpenSshEd25519
import dev.revssh.android.security.stripKotlinComments
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import net.schmizz.sshj.DefaultConfig
import net.schmizz.sshj.SSHClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.security.KeyPairGenerator
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class TunnelReworkTest {
    private class VirtualClock {
        var now = 0L
    }

    private class FakeSession(val name: String, val slot: String) : TunnelConnection {
        var running = true
        var isAuthenticatedDecoy = true
        var closedCount = 0
        val binds = mutableListOf<String>()
        var bindOk = true
        var execSlotHandler: (String) -> ExecOutcome? = { null }
        var onBindSuccess: (() -> Unit)? = null

        override val isRunning: Boolean get() = running

        override suspend fun execNoPty(command: String, timeoutMs: Long): ExecOutcome {
            execSlotHandler(command)?.let { return it }
            return ExecOutcome(0, "$slot\n", "")
        }

        override suspend fun bindSlotForward(slotHost: String, slotPort: Int, adbPort: Int): ForwardBindOutcome {
            binds += "$slotHost:$slotPort->$adbPort"
            return if (bindOk) {
                onBindSuccess?.invoke()
                ForwardBindOutcome(true, slotHost, slotPort)
            } else {
                ForwardBindOutcome(false, errorClass = "ConnectionException", errorDetail = "slot busy")
            }
        }

        override fun close() {
            closedCount++
            running = false
        }
    }

    private data class Rig(
        val clock: VirtualClock,
        val engine: SshjTunnelEngine,
        val tunnelSessions: MutableList<FakeSession>,
    )

    private fun makeRig(
        cloudPub: String? = null,
        deviceConnect: (Int, MutableList<FakeSession>) -> TunnelConnectResult,
        fleetConnect: () -> TunnelConnectResult = { TunnelConnectResult.Failure("unexpected fleet connect") },
        cloudAuthorizer: suspend (String) -> Boolean = { true },
        configOverride: (TunnelConfig) -> TunnelConfig = { it },
    ): Rig {
        val fleet = OpenSshEd25519.generateIdentity()
        val device = OpenSshEd25519.generateIdentity()
        val bc = BouncyCastleSupport.ensureInstalled()
        val hostWire = Ed25519KeyWire.wire51Of(KeyPairGenerator.getInstance("Ed25519", bc).generateKeyPair().public)!!
        val hostB64 = java.util.Base64.getEncoder().encodeToString(hostWire)
        val cfg0 = TunnelConfig(
            host = "host.example",
            port = 22,
            user = "tunnel-r",
            knownHosts = "host.example ssh-ed25519 $hostB64",
            fleetKey = fleet.privateKeyOpenSsh,
            adbPort = 5555,
            cloudAdbPubkey = cloudPub,
            devicePrivateKeyOpenSsh = device.privateKeyOpenSsh,
            deviceFingerprint = device.fingerprint,
        )
        val cfg = configOverride(cfg0)
        val clock = VirtualClock()
        val tunnelSessions = mutableListOf<FakeSession>()
        var devCalls = 0

        val factory = object : TunnelConnectionFactory {
            override suspend fun connect(
                host: String,
                port: Int,
                user: String,
                privateKeyOpenSsh: String,
                expectedHostWire51: ByteArray,
            ): TunnelConnectResult {
                return if (privateKeyOpenSsh == cfg.fleetKey) {
                    fleetConnect()
                } else {
                    devCalls++
                    deviceConnect(devCalls, tunnelSessions)
                }
            }
        }

        val slotStore = object : TunnelSlotStore {
            var v: String? = null
            override fun read(): String? = v
            override fun write(slotAddr: String) { v = slotAddr }
            override fun clear() { v = null }
        }

        val engine = SshjTunnelEngine(
            config = cfg,
            connectionFactory = factory,
            slotStore = slotStore,
            networkEpoch = NetworkEpochSource.NOOP,
            cloudKeyAuthorizer = cloudAuthorizer,
            sleep = { ms -> clock.now += ms },
            clockMs = { clock.now },
            jitterUnit = { 0.5 },
        )
        return Rig(clock, engine, tunnelSessions)
    }

    private fun slotLookupSession(slot: String): FakeSession =
        FakeSession("slotLookup", slot).apply {
            execSlotHandler = { cmd -> if (cmd == "get-slot") ExecOutcome(0, "$slot\n", "") else null }
        }

    private suspend fun spinUntil(maxSteps: Int = 500_000, cond: () -> Boolean) {
        var i = 0
        while (!cond() && i < maxSteps) {
            yield()
            i++
        }
    }

    @Test
    fun cloudKeyAuthorizerFirstTriggerRunsImmediatelyWithoutLongMinOverflow() = runBlocking {
        val slot = "127.0.1.40:2222"
        val authTimes = mutableListOf<Long>()
        lateinit var clockRef: VirtualClock
        val r = makeRig(
            cloudPub = "cloud-pub-token",
            deviceConnect = { idx, list ->
                when (idx) {
                    1 -> TunnelConnectResult.Connected(slotLookupSession(slot))
                    else -> {
                        val s = FakeSession("tunnel-$idx", slot)
                        list += s
                        TunnelConnectResult.Connected(s)
                    }
                }
            },
            cloudAuthorizer = {
                authTimes += clockRef.now
                true
            },
        )
        clockRef = r.clock

        val job = launch { r.engine.runLoop() }
        try {
            spinUntil { r.engine.stateFlow.value is TunnelState.Connected && authTimes.isNotEmpty() }
            assertEquals(TunnelState.Connected(slot), r.engine.stateFlow.value)
            assertEquals(1, authTimes.size)
            assertEquals(0L, authTimes[0])
        } finally {
            r.engine.stop()
            withTimeout(2_000L) { job.join() }
        }
    }

    @Test
    fun cloudKeyAuthorizerBindFailureDoesNotConsumeQuotaAnd10MinThrottleApplies() = runBlocking {
        val slot = "127.0.1.41:2222"
        // Part A: initial bind failures spanning >65s must NOT stamp cloud-key throttle.
        val authTimesA = mutableListOf<Long>()
        val modeA = ArrayDeque(listOf("slot", "bad", "slot", "good"))
        lateinit var rigA: Rig
        rigA = makeRig(
            cloudPub = "cloud-pub-A",
            deviceConnect = { _, list ->
                val tag = if (modeA.isNotEmpty()) modeA.removeFirst() else "good"
                when (tag) {
                    "slot" -> TunnelConnectResult.Connected(slotLookupSession(slot))
                    "bad" -> {
                        val s = FakeSession("badBind", slot).apply { bindOk = false }
                        TunnelConnectResult.Connected(s)
                    }
                    else -> {
                        val s = FakeSession("goodBind", slot)
                        list += s
                        TunnelConnectResult.Connected(s)
                    }
                }
            },
            cloudAuthorizer = {
                authTimesA += rigA.clock.now
                true
            },
        )
        val jobA = launch { rigA.engine.runLoop() }
        try {
            spinUntil { authTimesA.isNotEmpty() }
            assertEquals(1, authTimesA.size)
            assertTrue("authorizer must run at actual first successful bind after ~65s failed window, at=${authTimesA[0]}",
                authTimesA[0] >= SshjTunnelEngine.BIND_RETRY_WINDOW_MS && authTimesA[0] < 150_000L)
        } finally {
            rigA.engine.stop()
            withTimeout(2_000L) { jobA.join() }
        }

        // Part B: once actually invoked, subsequent quick reconnects are throttled for 10 minutes.
        val authTimesB = mutableListOf<Long>()
        var connectedBindCount = 0
        val queueB = ArrayDeque(listOf("slot", "t", "slot", "t", "slot", "t"))
        lateinit var rigB: Rig
        rigB = makeRig(
            cloudPub = "cloud-pub-B",
            deviceConnect = { _, list ->
                val tag = if (queueB.isNotEmpty()) queueB.removeFirst() else "t"
                if (tag == "slot") {
                    TunnelConnectResult.Connected(slotLookupSession(slot))
                } else {
                    val s = FakeSession("tunnelB${list.size}", slot).apply {
                        onBindSuccess = { connectedBindCount++ }
                    }
                    list += s
                    TunnelConnectResult.Connected(s)
                }
            },
            cloudAuthorizer = {
                authTimesB += rigB.clock.now
                true
            },
        )
        val jobB = launch { rigB.engine.runLoop() }
        try {
            spinUntil { authTimesB.size == 1 && connectedBindCount >= 1 }
            assertEquals(1, authTimesB.size)
            val tFirst = authTimesB[0]

            // Kill first transport -> quick reconnect (<10min) must NOT re-run authorizer.
            rigB.tunnelSessions.filter { it.name.startsWith("tunnelB") }.last().running = false
            spinUntil { connectedBindCount >= 2 }
            assertEquals(2, connectedBindCount)
            repeat(50) { yield() }
            assertEquals("reconnect within 10min must be throttled", 1, authTimesB.size)

            // Advance virtual clock beyond 10 minutes and drop link again -> authorizer runs a 2nd time.
            rigB.clock.now += SshjTunnelEngine.CLOUD_KEY_REAUTH_INTERVAL_MS + 5_000L
            rigB.tunnelSessions.filter { it.name.startsWith("tunnelB") }.last().running = false
            spinUntil { authTimesB.size >= 2 }
            assertEquals(2, authTimesB.size)
            assertTrue(authTimesB[1] - tFirst >= SshjTunnelEngine.CLOUD_KEY_REAUTH_INTERVAL_MS)
        } finally {
            rigB.engine.stop()
            withTimeout(2_000L) { jobB.join() }
        }

        assertTrue(SshjTunnelEngine.shouldTriggerCloudKeyThrottle("pub", 0L, null))
        assertFalse(SshjTunnelEngine.shouldTriggerCloudKeyThrottle("pub", 1000L, 0L))
        assertTrue(SshjTunnelEngine.shouldTriggerCloudKeyThrottle("pub", 600_000L, 0L))
        assertFalse(SshjTunnelEngine.shouldTriggerCloudKeyThrottle(null, 10_000_000L, null))
    }

    @Test
    fun cloudKeyAuthorizerOuterCancellationPropagatesInsteadOfBeingSwallowed() = runBlocking {
        val slot = "127.0.1.42:2222"
        val entered = AtomicBoolean(false)
        val r = makeRig(
            cloudPub = "cloud-pub-cancel",
            deviceConnect = { idx, list ->
                if (idx == 1) TunnelConnectResult.Connected(slotLookupSession(slot))
                else {
                    val s = FakeSession("tunnelC", slot)
                    list += s
                    TunnelConnectResult.Connected(s)
                }
            },
            cloudAuthorizer = {
                entered.set(true)
                awaitCancellation()
            },
        )
        val job = launch { r.engine.runLoop() }
        try {
            spinUntil { entered.get() }
            assertTrue(entered.get())
            job.cancel()
            withTimeout(2_000L) { job.join() }
            assertTrue(job.isCancelled)
            val stateAfterCancel = r.engine.stateFlow.value
            assertFalse(
                "cancellation must not be swallowed into Connected state, was $stateAfterCancel",
                stateAfterCancel is TunnelState.Connected,
            )
        } finally {
            r.engine.stop()
            withTimeout(2_000L) { job.join() }
        }

        // Static check: TunnelEngineProvider also rethrows CancellationException inside cloudKeyAuthorizer.
        val bases = generateSequence(File(System.getProperty("user.dir"))) { it.parentFile }.take(4).toList()
        val relPath = "src/main/java/dev/revssh/android/tunnel/TunnelEngine.kt"
        val f = bases.map { base -> File(base, relPath) }
            .firstOrNull { it.isFile }
            ?: bases.map { base -> File(base, "app/$relPath") }.first { it.isFile }
        val src = stripKotlinComments(f.readText(Charsets.UTF_8))
        val blockStart = src.indexOf("cloudKeyAuthorizer =")
        val block = src.substring(blockStart, blockStart + 300)
        assertTrue("provider cloudKeyAuthorizer must rethrow CancellationException", block.contains("catch (e: CancellationException)"))
    }

    private class RecordingExecCommand(
        override val exitStatus: Int?,
        override val inputStream: InputStream,
        override val errorStream: InputStream,
    ) : TunnelExecCommand {
        var joinCalled = false
        var closed = false
        override fun join(timeoutMs: Long, unit: TimeUnit) { joinCalled = true }
        override fun closeQuietly() { closed = true }
    }

    private class RecordingExecSession(private val cmd: RecordingExecCommand) : TunnelExecSession {
        var closed = false
        override fun exec(command: String): TunnelExecCommand = cmd
        override fun closeQuietly() { closed = true }
    }

    @Test
    fun execNoPtyHardTimeoutClosesSessionWithoutReadingNonEofStreams() = runBlocking {
        var streamReadAttempted = false
        val poisonStream = object : InputStream() {
            override fun read(): Int {
                streamReadAttempted = true
                throw AssertionError("must NOT read non-EOF stream on timeout")
            }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                streamReadAttempted = true
                throw AssertionError("must NOT read non-EOF stream on timeout")
            }
        }
        val cmd = RecordingExecCommand(exitStatus = null, inputStream = poisonStream, errorStream = poisonStream)
        val session = RecordingExecSession(cmd)
        val conn = SshjTunnelConnection(SSHClient(DefaultConfig())) { session }

        val t0 = System.nanoTime()
        val out = withTimeout(3_000L) { conn.execNoPty("get-slot", timeoutMs = 50L) }
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000L

        assertTrue(out.timedOut)
        assertNull(out.exitCode)
        assertFalse("must never touch inputStream.read when exitStatus is null on timeout", streamReadAttempted)
        assertTrue(cmd.joinCalled && cmd.closed)
        assertTrue("session must be closed immediately on hard timeout", session.closed)
        assertTrue("must return promptly without blocking, took ${elapsedMs}ms", elapsedMs < 2000L)

        // Success path with non-null exitStatus reads bounded stdout normally.
        val okCmd = RecordingExecCommand(
            exitStatus = 0,
            inputStream = ByteArrayInputStream("127.0.1.7:2222\n".toByteArray()),
            errorStream = ByteArrayInputStream(ByteArray(0)),
        )
        val okSession = RecordingExecSession(okCmd)
        val conn2 = SshjTunnelConnection(SSHClient(DefaultConfig())) { okSession }
        val okOut = conn2.execNoPty("get-slot", timeoutMs = 1000L)
        assertFalse(okOut.timedOut)
        assertEquals(0, okOut.exitCode)
        assertEquals("127.0.1.7:2222", okOut.stdout.trim())
        assertTrue(okCmd.closed && okSession.closed)
    }

    @Test
    fun pendingApprovalReminderAfterThresholdKeepsPollingAndAutoConnectsWhenApproved() = runBlocking {
        val fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        val before = SshjTunnelEngine.pendingApprovalState(fp, SshjTunnelEngine.PENDING_REMINDER_THRESHOLD_MS - 1)
        assertNull(before.hint)
        assertEquals(TunnelState.PendingApproval(fp), before)

        val after = SshjTunnelEngine.pendingApprovalState(fp, SshjTunnelEngine.PENDING_REMINDER_THRESHOLD_MS + 120_000L)
        assertEquals(fp, after.fingerprint)
        assertNotNull(after.hint)
        assertTrue(after.hint!!.contains(fp))
        assertTrue(after.hint!!.contains("rejected") || after.hint!!.contains("blacklisted"))

        // End-to-end virtual clock runLoop test: approval granted only after reminder is emitted.
        val slot = "127.0.1.43:2222"
        var sawReminderHint = false
        var expectedDeviceFp = ""
        var slotServedAfterApproval = false
        var tunnelSess: FakeSession? = null
        val r = makeRig(
            cloudPub = null,
            deviceConnect = { idx, list ->
                when {
                    idx == 1 -> TunnelConnectResult.AuthDenied("not approved yet")
                    !sawReminderHint -> TunnelConnectResult.AuthDenied("still pending")
                    !slotServedAfterApproval -> {
                        slotServedAfterApproval = true
                        TunnelConnectResult.Connected(slotLookupSession(slot))
                    }
                    else -> {
                        val s = FakeSession("tunnelAfterApproval-${list.size}", slot)
                        list += s
                        tunnelSess = s
                        TunnelConnectResult.Connected(s)
                    }
                }
            },
            fleetConnect = {
                val s = FakeSession("fleetEnroll", "")
                s.execSlotHandler = { cmd ->
                    if (cmd.startsWith("enroll ")) ExecOutcome(0, "PENDING $expectedDeviceFp\n", "") else null
                }
                TunnelConnectResult.Connected(s)
            },
            configOverride = { cfg ->
                expectedDeviceFp = cfg.deviceFingerprint
                cfg
            },
        )

        val collector = launch(start = CoroutineStart.UNDISPATCHED) {
            r.engine.stateFlow.collect { st ->
                if (st is TunnelState.PendingApproval && st.hint != null) {
                    assertEquals(true, st.hint!!.contains(st.fingerprint))
                    sawReminderHint = true
                }
            }
        }
        val job = launch { r.engine.runLoop() }
        try {
            spinUntil { r.engine.stateFlow.value is TunnelState.Connected }
            assertTrue("expected PendingApproval hint with fingerprint reminder before approval", sawReminderHint)
            assertEquals(TunnelState.Connected(slot), r.engine.stateFlow.value)
            assertTrue("virtual time spent in pending polling should exceed 10min and be bounded, now=${r.clock.now}",
                r.clock.now >= SshjTunnelEngine.PENDING_REMINDER_THRESHOLD_MS && r.clock.now < 20 * 60_000L)
            assertTrue(tunnelSess != null)
        } finally {
            collector.cancel()
            r.engine.stop()
            withTimeout(2_000L) { job.join() }
        }
    }
}
