package dev.revssh.android.tunnel

import dev.revssh.android.config.KnownHostsValidator
import dev.revssh.android.crypto.OpenSshEd25519
import dev.revssh.android.crypto.SshEd25519Wire
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlin.random.Random
import java.util.concurrent.atomic.AtomicBoolean

/**
 * SSHJ reverse-tunnel state machine implementing TunnelEngine.
 *
 * Pure Kotlin coroutine core (no Android framework types in constructor) so JVM unit
 * tests drive virtual clock / fake transport / fake network epochs deterministically.
 */
class SshjTunnelEngine(
    private val config: TunnelConfig,
    private val connectionFactory: TunnelConnectionFactory = SshjTunnelConnectionFactory(),
    private val slotStore: TunnelSlotStore,
    private val networkEpoch: NetworkEpochSource = NetworkEpochSource.NOOP,
    private val cloudKeyAuthorizer: suspend (String) -> Boolean = { false },
    private val sleep: suspend (Long) -> Unit = { kotlinx.coroutines.delay(it) },
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val jitterUnit: () -> Double = { Random.nextDouble() },
) : TunnelEngine {
    private val mutableState = MutableStateFlow<TunnelState>(TunnelState.Idle)
    override val stateFlow: StateFlow<TunnelState> = mutableState.asStateFlow()

    @Volatile
    private var stopped = false

    @Volatile
    private var activeConnection: TunnelConnection? = null

    private val loopClaimed = AtomicBoolean(false)
    private val closedResourcesOnce = AtomicBoolean(false)

    override suspend fun enroll(): TunnelState {
        if (stopped) return stateFlow.value
        val prereq = checkPrerequisites()
            ?: run {
                mutableState.value = TunnelState.Error("invalid bootstrap keys or known_hosts wire")
                return stateFlow.value
            }

        mutableState.value = TunnelState.Connecting
        val connResult = try {
            connectionFactory.connect(
                config.host, config.port, config.user, config.fleetKey, prereq.hostWire,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            TunnelConnectResult.Failure("enroll connect exception (${t.javaClass.simpleName})")
        }

        return when (connResult) {
            is TunnelConnectResult.HostKeyMismatch -> {
                mutableState.value = TunnelState.HostKeyMismatch(connResult.detail)
                stateFlow.value
            }
            is TunnelConnectResult.AuthDenied -> {
                mutableState.value = TunnelState.Error("fleet key publickey auth denied")
                stateFlow.value
            }
            is TunnelConnectResult.Failure -> {
                mutableState.value = TunnelState.Error(connResult.detail)
                stateFlow.value
            }
            is TunnelConnectResult.Connected -> {
                val session = connResult.connection
                try {
                    if (!session.isRunning) {
                        mutableState.value = TunnelState.Error("enroll transport stopped")
                        return stateFlow.value
                    }
                    val outcome = session.execNoPty(
                        TunnelProtocolWhitelist.enrollCommand(prereq.deviceB64),
                        ENROLL_EXEC_TIMEOUT_MS,
                    )
                    mutableState.value = when (val d = EnrollOutputClassifier.classify(outcome, prereq.deviceFingerprint)) {
                        is EnrollDecision.Pending -> TunnelState.PendingApproval(d.fingerprint)
                        is EnrollDecision.Blacklisted -> TunnelState.Blacklisted(d.detail)
                        is EnrollDecision.RateLimited -> TunnelState.Error(d.detail)
                        is EnrollDecision.Rejected -> TunnelState.Error(d.detail)
                    }
                    stateFlow.value
                } catch (e: CancellationException) {
                    throw e
                } catch (t: Throwable) {
                    mutableState.value = TunnelState.Error("enroll exec failed (${t.javaClass.simpleName})")
                    stateFlow.value
                } finally {
                    runCatching { session.close() }
                }
            }
        }
    }

    override suspend fun runLoop() {
        if (stopped) return
        if (!loopClaimed.compareAndSet(false, true)) return
        try {
            val prereq = checkPrerequisites()
            if (prereq == null) {
                mutableState.value = TunnelState.Error("invalid bootstrap keys or known_hosts wire")
                return
            }
            runMainLoop(prereq)
        } finally {
            closeResourcesOnce()
            activeConnection = null
        }
    }

    override fun stop() {
        stopped = true
        val current = activeConnection
        activeConnection = null
        runCatching { current?.close() }
        mutableState.value = TunnelState.Idle
        closeResourcesOnce()
    }

    private data class Prerequisites(
        val hostWire: ByteArray,
        val deviceB64: String,
        val deviceFingerprint: String,
    )

    private fun checkPrerequisites(): Prerequisites? {
        val hostWire = KnownHostsValidator.extractWire(config.knownHosts) ?: return null
        if (hostWire.size != SshEd25519Wire.WIRE_LEN) return null
        val devParsed = try {
            OpenSshEd25519.validatePrivateKey(config.devicePrivateKeyOpenSsh)
        } catch (_: Exception) {
            return null
        }
        try {
            OpenSshEd25519.validatePrivateKey(config.fleetKey)
        } catch (_: Exception) {
            return null
        }
        val deviceB64 = Ed25519KeyWire.canonicalB64FromWire(devParsed.publicKeyWire)
        val localFp = SshEd25519Wire.fingerprint(devParsed.publicKeyWire)
        if (config.deviceFingerprint.isNotBlank() && config.deviceFingerprint != localFp) return null
        return Prerequisites(hostWire, deviceB64, localFp)
    }

    private sealed class DeviceSlotAttempt {
        data class Assigned(val slotAddr: String) : DeviceSlotAttempt()
        data object AuthDenied : DeviceSlotAttempt()
        data class HostKeyMismatch(val detail: String) : DeviceSlotAttempt()
        data class Retryable(val detail: String) : DeviceSlotAttempt()
    }

    private suspend fun fetchSlotWithDeviceKey(prereq: Prerequisites): DeviceSlotAttempt {
        val r = try {
            connectionFactory.connect(
                config.host, config.port, config.user, config.devicePrivateKeyOpenSsh, prereq.hostWire,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            return DeviceSlotAttempt.Retryable("get-slot connect exception (${t.javaClass.simpleName})")
        }
        return when (r) {
            is TunnelConnectResult.HostKeyMismatch -> DeviceSlotAttempt.HostKeyMismatch(r.detail)
            is TunnelConnectResult.AuthDenied -> DeviceSlotAttempt.AuthDenied
            is TunnelConnectResult.Failure -> DeviceSlotAttempt.Retryable(r.detail)
            is TunnelConnectResult.Connected -> {
                val s = r.connection
                try {
                    if (!s.isRunning) return DeviceSlotAttempt.Retryable("device slot session not running")
                    val out = s.execNoPty(TunnelProtocolWhitelist.GET_SLOT_COMMAND, SLOT_EXEC_TIMEOUT_MS)
                    when (val sd = SlotOutputClassifier.classify(out)) {
                        is SlotDecision.Assigned -> DeviceSlotAttempt.Assigned(sd.slotAddr)
                        is SlotDecision.Error -> DeviceSlotAttempt.Retryable(sd.detail)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (t: Throwable) {
                    DeviceSlotAttempt.Retryable("get-slot exec failed (${t.javaClass.simpleName})")
                } finally {
                    runCatching { s.close() }
                }
            }
        }
    }

    private suspend fun runMainLoop(prereq: Prerequisites) {
        var reconnectBase = RECONNECT_BACKOFF_BASE_MS

        while (!stopped) {
            yield()
            when (val slotAttempt = fetchSlotWithDeviceKey(prereq)) {
                is DeviceSlotAttempt.HostKeyMismatch -> {
                    mutableState.value = TunnelState.HostKeyMismatch(slotAttempt.detail)
                    return
                }
                is DeviceSlotAttempt.Assigned -> {
                    slotStoreSafeWrite(slotAttempt.slotAddr)
                    val terminal = runTunnelSessionOnce(prereq, slotAttempt.slotAddr)
                    if (terminal) return
                    val wasConnected = lastSessionWasConnected
                    lastSessionWasConnected = false
                    if (stopped) return
                    val waitBase = if (wasConnected) RECONNECT_BACKOFF_BASE_MS else reconnectBase
                    sleepInterruptible(jittered(waitBase, 0.2), allowNetworkWake = true)
                    reconnectBase = if (wasConnected) RECONNECT_BACKOFF_BASE_MS
                    else minOf(RECONNECT_BACKOFF_CAP_MS, reconnectBase * 2)
                }
                is DeviceSlotAttempt.Retryable -> {
                    mutableState.value = TunnelState.Error(slotAttempt.detail)
                    sleepInterruptible(jittered(reconnectBase, 0.2), allowNetworkWake = true)
                    reconnectBase = minOf(RECONNECT_BACKOFF_CAP_MS, reconnectBase * 2)
                }
                DeviceSlotAttempt.AuthDenied -> {
                    // Device public key rejected at auth: enroll with fleet key once, then handle outcome.
                    val enrollState = enroll()
                    when (enrollState) {
                        is TunnelState.HostKeyMismatch,
                        is TunnelState.Blacklisted,
                        -> return // Terminal: 0 automatic retries.

                        is TunnelState.PendingApproval -> {
                            val approvedSlot = pollPendingUntilApproved(prereq, enrollState.fingerprint)
                            if (stopped || mutableState.value is TunnelState.HostKeyMismatch) return
                            if (approvedSlot != null) {
                                slotStoreSafeWrite(approvedSlot)
                                val terminal = runTunnelSessionOnce(prereq, approvedSlot)
                                if (terminal) return
                                lastSessionWasConnected = false
                                if (stopped) return
                                sleepInterruptible(jittered(RECONNECT_BACKOFF_BASE_MS, 0.2), allowNetworkWake = true)
                            }
                        }
                        is TunnelState.Error -> {
                            val rateLimited = enrollState.detail.contains("rate limit") ||
                                enrollState.detail.contains("capacity limit")
                            if (rateLimited) {
                                // Long backoff + high-priority alert (already set in Error state).
                                sleepInterruptible(RATE_LIMIT_BACKOFF_MS, allowNetworkWake = false)
                            } else {
                                sleepInterruptible(jittered(reconnectBase, 0.2), allowNetworkWake = true)
                                reconnectBase = minOf(RECONNECT_BACKOFF_CAP_MS, reconnectBase * 2)
                            }
                        }
                        else -> sleepInterruptible(RECONNECT_BACKOFF_BASE_MS, allowNetworkWake = true)
                    }
                }
            }
        }
    }

    @Volatile
    private var lastSessionWasConnected: Boolean = false

    @Volatile
    private var lastCloudKeyAttemptAtMs: Long? = null

    private suspend fun pollPendingUntilApproved(prereq: Prerequisites, fingerprint: String): String? {
        var pollBase = PENDING_POLL_BASE_MS
        val pendingSinceMs = clockMs()
        while (!stopped) {
            val elapsed = (clockMs() - pendingSinceMs).coerceAtLeast(0L)
            val nextState = pendingApprovalState(fingerprint, elapsed)
            if (mutableState.value != nextState) {
                mutableState.value = nextState
            }
            val poll = fetchSlotWithDeviceKey(prereq)
            when (poll) {
                is DeviceSlotAttempt.Assigned -> return poll.slotAddr
                is DeviceSlotAttempt.HostKeyMismatch -> {
                    mutableState.value = TunnelState.HostKeyMismatch(poll.detail)
                    return null
                }
                DeviceSlotAttempt.AuthDenied,
                is DeviceSlotAttempt.Retryable,
                -> Unit // Stay in PendingApproval state and keep polling with jittered backoff.
            }
            sleepInterruptible(jittered(pollBase, 0.2), allowNetworkWake = true)
            pollBase = minOf(PENDING_POLL_CAP_MS, (pollBase * 3) / 2)
        }
        return null
    }

    /**
     * Runs one SSH device tunnel session through bind retry and liveness monitoring.
     * Returns true only when a terminal non-retryable state (host key mismatch) occurred.
     */
    private suspend fun runTunnelSessionOnce(
        prereq: Prerequisites,
        slotAddr: String,
    ): Boolean {
        if (!SlotAddressValidator.isValidSlotAddr(slotAddr)) return false
        lastSessionWasConnected = false
        mutableState.value = TunnelState.Connecting
        val r = try {
            connectionFactory.connect(
                config.host, config.port, config.user, config.devicePrivateKeyOpenSsh, prereq.hostWire,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            TunnelConnectResult.Failure("tunnel connect exception (${t.javaClass.simpleName})")
        }

        when (r) {
            is TunnelConnectResult.HostKeyMismatch -> {
                mutableState.value = TunnelState.HostKeyMismatch(r.detail)
                return true
            }
            is TunnelConnectResult.AuthDenied -> {
                mutableState.value = TunnelState.Connecting
                return false
            }
            is TunnelConnectResult.Failure -> {
                mutableState.value = TunnelState.Error(r.detail)
                return false
            }
            is TunnelConnectResult.Connected -> {
                val session = r.connection
                activeConnection = session
                try {
                    if (!session.isRunning) {
                        mutableState.value = TunnelState.Error("tunnel transport not running")
                        return false
                    }
                    val boundSlot = bindForwardWithRetry(session, slotAddr)
                    if (boundSlot == null) {
                        mutableState.value = if (session.isRunning) {
                            TunnelState.Error("remote forward bind failed; refreshing slot")
                        } else {
                            TunnelState.Error("tunnel link lost before bind")
                        }
                        return false
                    }

                    val cloudPub = config.cloudAdbPubkey
                    if (!cloudPub.isNullOrBlank() &&
                        shouldTriggerCloudKeyThrottle(cloudPub, clockMs(), lastCloudKeyAttemptAtMs)
                    ) {
                        // Stamp only when actually invoking (after bind success), never pre-consumed on bind failure.
                        lastCloudKeyAttemptAtMs = clockMs()
                        try {
                            withTimeoutOrNull(CLOUD_KEY_AUTH_TIMEOUT_MS) {
                                try {
                                    cloudKeyAuthorizer(cloudPub)
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (_: Throwable) {
                                    false
                                }
                            }
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: Throwable) {
                            // Best-effort authorizer failure must never kill the tunnel session.
                        }
                    }

                    if (stopped || !session.isRunning) return false
                    mutableState.value = TunnelState.Connected(boundSlot)
                    lastSessionWasConnected = true

                    while (!stopped && session.isRunning) {
                        sleep(PORT_MONITOR_INTERVAL_MS)
                        yield()
                    }
                    if (stopped) return false

                    // KeepAlive / socket reader stopped transport -> unexpected link loss.
                    mutableState.value = TunnelState.Error("tunnel link lost; reconnecting")
                    return false
                } finally {
                    activeConnection = null
                    runCatching { session.close() }
                }
            }
        }
    }

    /**
     * Binds -R <slot>:2222 with >=60s retry window and 3-5s backoff. On failure refreshes
     * get-slot over the same session and NEVER marks Connected until bind succeeds.
     */
    private suspend fun bindForwardWithRetry(session: TunnelConnection, initialSlot: String): String? {
        val startedAt = clockMs()
        var slot = initialSlot
        while (!stopped) {
            if (!session.isRunning) return null
            if (clockMs() - startedAt >= BIND_RETRY_WINDOW_MS) return null
            val host = SlotAddressValidator.hostOf(slot)
            val outcome = try {
                session.bindSlotForward(host, SlotAddressValidator.SLOT_PORT, config.adbPort)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                ForwardBindOutcome(false, errorClass = "exception")
            }
            if (outcome.ok && outcome.address == host && outcome.port == SlotAddressValidator.SLOT_PORT && session.isRunning) {
                slotStoreSafeWrite(slot)
                return slot
            }

            // Refresh get-slot so slot changes / conflicts are picked up on retry.
            if (session.isRunning) {
                try {
                    val refresh = session.execNoPty(TunnelProtocolWhitelist.GET_SLOT_COMMAND, SLOT_EXEC_TIMEOUT_MS)
                    when (val sd = SlotOutputClassifier.classify(refresh)) {
                        is SlotDecision.Assigned -> slot = sd.slotAddr
                        else -> Unit
                    }
                } catch (_: Exception) {
                    // Keep current slot candidate if refresh fails.
                }
            }
            val delayMs = jitteredBetween(BIND_RETRY_MIN_DELAY_MS, BIND_RETRY_MAX_DELAY_MS)
            sleepInterruptible(delayMs, allowNetworkWake = true)
        }
        return null
    }

    private fun slotStoreSafeWrite(slot: String) {
        if (SlotAddressValidator.isValidSlotAddr(slot)) {
            runCatching { slotStore.write(slot) }
        }
    }

    private fun jittered(baseMs: Long, fraction: Double): Long {
        val u = jitterUnit().coerceIn(0.0, 0.999999)
        val delta = ((u * 2.0 - 1.0) * fraction * baseMs).toLong()
        return (baseMs + delta).coerceAtLeast(200L)
    }

    private fun jitteredBetween(minMs: Long, maxMs: Long): Long {
        val u = jitterUnit().coerceIn(0.0, 0.999999)
        return minMs + (u * (maxMs - minMs + 1)).toLong().coerceIn(0L, maxMs - minMs)
    }

    private suspend fun sleepInterruptible(durationMs: Long, allowNetworkWake: Boolean) {
        var remaining = durationMs
        val startEpoch = networkEpoch.currentEpoch()
        while (remaining > 0L && !stopped) {
            if (allowNetworkWake && networkEpoch.currentEpoch() != startEpoch) return
            val slice = minOf(remaining, SLEEP_SLICE_MS)
            sleep(slice)
            yield()
            remaining -= slice
            if (allowNetworkWake && networkEpoch.currentEpoch() != startEpoch) return
        }
    }

    private fun closeResourcesOnce() {
        if (closedResourcesOnce.compareAndSet(false, true)) {
            runCatching { networkEpoch.close() }
        }
    }

    companion object {
        const val CLOUD_KEY_REAUTH_INTERVAL_MS = 10 * 60_000L
        const val ENROLL_EXEC_TIMEOUT_MS = 30_000L
        const val SLOT_EXEC_TIMEOUT_MS = 15_000L

        const val PENDING_POLL_BASE_MS = 8_000L
        const val PENDING_POLL_CAP_MS = 18_000L
        const val RATE_LIMIT_BACKOFF_MS = 65_000L

        const val RECONNECT_BACKOFF_BASE_MS = 1_000L
        const val RECONNECT_BACKOFF_CAP_MS = 10_000L

        // Must cover OpenSSH ClientAlive server-side old listener release (~39.4s in T0).
        const val BIND_RETRY_WINDOW_MS = 65_000L
        const val BIND_RETRY_MIN_DELAY_MS = 3_000L
        const val BIND_RETRY_MAX_DELAY_MS = 5_000L

        const val PORT_MONITOR_INTERVAL_MS = 300L
        const val SLEEP_SLICE_MS = 250L
        const val CLOUD_KEY_AUTH_TIMEOUT_MS = 10_000L
        const val PENDING_REMINDER_THRESHOLD_MS = 10 * 60_000L

        fun isTerminalNoRetryState(state: TunnelState): Boolean =
            state is TunnelState.HostKeyMismatch || state is TunnelState.Blacklisted

        fun shouldTriggerCloudKeyThrottle(
            cloudPubKey: String?,
            nowMs: Long,
            lastAttemptAtMs: Long?,
        ): Boolean = !cloudPubKey.isNullOrBlank() && (
            lastAttemptAtMs == null || (nowMs >= lastAttemptAtMs && nowMs - lastAttemptAtMs >= CLOUD_KEY_REAUTH_INTERVAL_MS)
        )

        fun pendingApprovalState(fingerprint: String, pendingElapsedMs: Long): TunnelState.PendingApproval =
            if (pendingElapsedMs < PENDING_REMINDER_THRESHOLD_MS) {
                TunnelState.PendingApproval(fingerprint)
            } else {
                val minutes = pendingElapsedMs / 60_000L
                TunnelState.PendingApproval(
                    fingerprint,
                    hint = "Pending approval for ${minutes}m; verify fingerprint $fingerprint is still pending (not rejected/blacklisted) on cloud",
                )
            }
    }
}
