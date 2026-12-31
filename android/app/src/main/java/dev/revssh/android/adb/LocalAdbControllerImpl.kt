package dev.revssh.android.adb

import dev.revssh.android.service.UserStopSignals
import dev.revssh.android.shizuku.ShizukuAdbBridge
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.merge
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext

/**
 * T3 LocalAdbController per T0 Spike findings:
 * - Shizuku IAdbManager runs only inside our UserService (shell UID); used to authorize
 *   RSA public keys via legacy RSAPUBLICKEY 'PK' trigger + allowDebugging(true, key).
 * - Port switching uses pure-Java local ADB services tcpip:<port> and usb: (never setprop).
 * - Switching ports restarts adbd and kills non-root Shizuku (expected); App process survives
 *   and keeps controlling local ADB with its own persisted RSA key over 127.0.0.1.
 */
class LocalAdbControllerImpl(
    private val bridge: ShizukuAdbBridge,
    private val transport: AdbLocalTransport,
    private val stateStore: AdbLocalStateStore,
    private val portProbe: (Int) -> Boolean = { LocalAdbClient.probeTcpListen(it, 200) },
    private val tlsPortResolver: TlsPortResolver,
    private val sleep: suspend (Long) -> Unit = { kotlinx.coroutines.delay(it) },
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val healthPollIntervalMs: Long = HEALTH_POLL_INTERVAL_MS,
    private val healthTickOverride: Flow<Unit>? = null,
    private val isUserStopSignalRecent: () -> Boolean = { UserStopSignals.wasRecentUserStop() },
) : LocalAdbController {

    @Volatile
    private var cachedLocalAuthOk = false

    /** Monotonic-clock based self-operation suppression deadline (adbd restart window). */
    @Volatile
    private var selfOpSuppressUntilMs: Long = Long.MIN_VALUE

    /** True once TCP is enabled and expected to stay listening unless manually disabled. */
    @Volatile
    private var tcpExpectedAfterEnable: Boolean = false

    /** Last observed non-suppressed listening state for external adbd TCP stop detection. */
    @Volatile
    private var lastObservedListening: Boolean = false

    /** True iff Shizuku unavailability was observed inside our own self-operation window. */
    @Volatile
    private var shizukuLostBySelfOp: Boolean = false

    override suspend fun probeState(): AdbControlState = withContext(Dispatchers.IO) {
        val port = normalizedPort(stateStore.lastPort)
        val listening = safeProbe(port)
        if (listening) {
            return@withContext AdbControlState.Ready(
                tcpPort = port,
                listening = true,
                authorized = cachedLocalAuthOk,
            )
        }
        if (stateStore.manualDisabled) return@withContext AdbControlState.Disabled
        if (bridge.isBinderAlive()) {
            if (!bridge.hasPermission()) bridge.maybeRequestPermission()
            return@withContext AdbControlState.Ready(tcpPort = port, listening = false, authorized = false)
        }
        return@withContext AdbControlState.ShizukuUnavailable("Shizuku binder is not running")
    }

    override suspend fun enableTcp(port: Int): AdbControlResult {
        if (!isValidPort(port)) return AdbControlResult.Failure("port must be in $MIN_PORT..$MAX_PORT")
        return withContext(Dispatchers.IO) {
            markSelfOperation()
            try {
                val result = doEnableTcp(port)
                val verifiedListening = safeProbe(port)
                if (result is AdbControlResult.Success && verifiedListening) {
                    // Commit state ONLY after both operation and real LISTEN verification succeed.
                    stateStore.manualDisabled = false
                    stateStore.lastPort = port
                    cachedLocalAuthOk = true
                    tcpExpectedAfterEnable = true
                    lastObservedListening = true
                    AdbControlResult.Success
                } else if (result is AdbControlResult.Success) {
                    AdbControlResult.Failure("local ADB port $port is not listening after enable")
                } else {
                    // Failure preserves prior manualDisabled and lastPort untouched.
                    result
                }
            } finally {
                markSelfOperation()
            }
        }
    }

    override suspend fun disableTcp(): AdbControlResult = withContext(Dispatchers.IO) {
        markSelfOperation()
        try {
            val port = normalizedPort(stateStore.lastPort)
            val candidates = listOf(port, DEFAULT_PORT).distinct().filter { it in MIN_PORT..MAX_PORT && safeProbe(it) }

            var sentCommand = false
            for (p in candidates) {
                val ch = try {
                    transport.openLegacy(p, false)
                } catch (_: Throwable) {
                    null
                }
                if (ch != null) {
                    markSelfOperation()
                    try {
                        ch.callServiceBlocking("usb:", 8000L)
                        sentCommand = true
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        sentCommand = true
                    } finally {
                        runCatching { ch.close() }
                    }
                    if (sentCommand) break
                }
            }

            if (!sentCommand) {
                val tlsPort = resolveTlsPortQuietly(2500L)
                if (tlsPort != null && tlsPort > 0) {
                    val ch = try {
                        transport.openStls(tlsPort)
                    } catch (_: Throwable) {
                        null
                    }
                    if (ch != null) {
                        markSelfOperation()
                        try {
                            ch.callServiceBlocking("usb:", 8000L)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: Throwable) {
                            // adbd may close TLS immediately while restarting into USB mode.
                        } finally {
                            runCatching { ch.close() }
                        }
                    }
                }
            }

            val closedOk = waitForPortState(port, expectedOpen = false, timeoutMs = 12_000L)
            val defaultClosed = if (port == DEFAULT_PORT) true else waitForPortState(DEFAULT_PORT, expectedOpen = false, timeoutMs = 500L)
            if (closedOk && defaultClosed) {
                stateStore.manualDisabled = true
                cachedLocalAuthOk = false
                tcpExpectedAfterEnable = false
                lastObservedListening = false
                AdbControlResult.Success
            } else {
                AdbControlResult.Failure("local ADB TCP port $port is still listening or usb: command could not be delivered")
            }
        } finally {
            markSelfOperation()
        }
    }

    override suspend fun authorizeCloudKey(pubKeyB64: String): AdbControlResult {
        val canonical = try {
            dev.revssh.android.shizuku.AdbKeyCodec.validateAdbPubB64Strict(pubKeyB64)
        } catch (_: IllegalArgumentException) {
            return AdbControlResult.Failure("invalid cloud ADB RSA public key format (expected single base64 Android RSA token)")
        }
        // Never override user's manual disable: automatic pre-authorization must not open ports.
        if (stateStore.manualDisabled) {
            return AdbControlResult.Failure("local ADB TCP was manually disabled by user; authorize cloud key requires manual re-enable first")
        }
        return withContext(Dispatchers.IO) {
            if (!bridge.isBinderAlive()) {
                return@withContext AdbControlResult.Failure("Shizuku is not running; cannot pre-authorize cloud ADB key")
            }
            if (!bridge.hasPermission()) {
                bridge.maybeRequestPermission()
                return@withContext AdbControlResult.Failure("Shizuku permission is not granted to RevSSH")
            }

            // Automatic pre-authorization ONLY uses already-listening legacy ports (never opens TCP itself).
            val legacyPort = findOpenLegacyPort(normalizedPort(stateStore.lastPort))
            if (legacyPort == null) {
                return@withContext AdbControlResult.Failure(
                    "local ADB legacy TCP port is closed; enable local ADB TCP manually (or one-time USB adb tcpip) before pre-authorizing cloud key",
                )
            }

            val authorized = try {
                transport.authorizeViaPkPrompt(legacyPort, canonical, bridge, timeoutMs = 7000L)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                false
            }
            if (!authorized) {
                return@withContext AdbControlResult.Failure("cloud ADB RSA key authorization timed out waiting for adbd acceptance")
            }

            pollPairedKey(canonical, attempts = 8, intervalMs = 150L)
            cachedLocalAuthOk = true
            AdbControlResult.Success
        }
    }

    /**
     * Composite background health stream consumed by T2 TunnelKeepAliveService +
     * KeepAliveAlertMonitor (emitting false triggers SHIZUKU_LOST debounced alert):
     * - Emits true (no false alert) during manualDisabled, self-operation window, or recent user stop.
     * - While port is listening: emits true iff Shizuku is usable (binder + permission) or Shizuku
     *   loss was caused by our own self-op (shizukuLostBySelfOp latch, cleared on Shizuku recovery).
     * - External Shizuku stop after recovery or permission revocation (isBinderAlive=true,
     *   hasPermission=false) emits false in both listening and non-listening states; external TCP
     *   port loss while expected/previously listening also emits false, with true on recovery.
     */
    override fun observeShizukuAlive(): Flow<Boolean> {
        val periodicTicks: Flow<Boolean?> = (healthTickOverride ?: flow {
            while (currentCoroutineContext().isActive) {
                emit(Unit)
                delay(healthPollIntervalMs)
            }
        }).map { null }
        val shizukuEvents: Flow<Boolean?> = bridge.observeAlive().map { v -> v as Boolean? }
        return merge(shizukuEvents, periodicTicks)
            .onStart { emit(null) }
            .map { flowUsableHint -> evaluateCompositeHealth(flowUsableHint) }
            .distinctUntilChanged()
    }

    internal fun markSelfOperation() {
        selfOpSuppressUntilMs = clockMs() + SELF_OP_SUPPRESS_MS
        if (isShizukuUsableNow(null)) {
            shizukuLostBySelfOp = false
        }
    }

    internal fun isInSelfOperationWindow(): Boolean = clockMs() < selfOpSuppressUntilMs

    private fun isShizukuUsableNow(flowUsableHint: Boolean?): Boolean {
        val direct = try {
            bridge.isBinderAlive() && bridge.hasPermission()
        } catch (_: Throwable) {
            false
        }
        return if (flowUsableHint != null) flowUsableHint && direct else direct
    }

    internal fun evaluateCompositeHealth(flowUsableHint: Boolean? = null): Boolean {
        val shizukuUsable = isShizukuUsableNow(flowUsableHint)
        val inSelfOpWindow = isInSelfOperationWindow()

        // Latch self-op-caused Shizuku loss only inside our self-op window; clear once usable again.
        if (shizukuUsable) {
            shizukuLostBySelfOp = false
        } else if (inSelfOpWindow) {
            shizukuLostBySelfOp = true
        }

        val manualDisabled = stateStore.manualDisabled
        if (manualDisabled || inSelfOpWindow || isUserStopSignalRecent()) {
            if (manualDisabled) lastObservedListening = false
            else if (safeProbe(normalizedPort(stateStore.lastPort))) lastObservedListening = true
            return true
        }

        val port = normalizedPort(stateStore.lastPort)
        if (safeProbe(port)) {
            lastObservedListening = true
            // Listening port is healthy iff Shizuku is usable or Shizuku exit came from our self-op.
            return shizukuUsable || shizukuLostBySelfOp
        }

        // Port closed (outside manualDisabled / self-op / user-stop suppression).
        // Keep lastObservedListening latched until recovery/manualDisabled so fault does not flap.
        return !(tcpExpectedAfterEnable || lastObservedListening || !shizukuUsable)
    }

    private suspend fun doEnableTcp(port: Int): AdbControlResult {
        // Idempotent fast path: already listening with a working local legacy session.
        if (safeProbe(port)) {
            val existing = tryOpenLegacyQuietly(port)
            if (existing != null) {
                existing.close()
                return AdbControlResult.Success
            }
            if (!bridge.isBinderAlive()) return AdbControlResult.Success
        }

        // Path 1: already-authorized App key over an existing local channel (legacy 5555 or A_STLS).
        val existingLegacyPort = listOf(port, DEFAULT_PORT).distinct().firstOrNull { safeProbe(it) }
        if (existingLegacyPort != null) {
            val ch = tryOpenLegacyQuietly(existingLegacyPort)
            if (ch != null) {
                markSelfOperation()
                callServiceTolerant(ch, "tcpip:$port", 10_000L)
                if (waitForPortState(port, expectedOpen = true, timeoutMs = 12_000L)) {
                    return AdbControlResult.Success
                }
            }
        }

        val tlsViaMdns = resolveTlsPortQuietly(2500L)
        if (tlsViaMdns != null && tlsViaMdns > 0) {
            if (sendTcpIpOverStls(tlsViaMdns, port)) {
                if (waitForPortState(port, expectedOpen = true, timeoutMs = 12_000L)) {
                    return AdbControlResult.Success
                }
            }
        }

        // Path 2: needs Shizuku to authorize App's RSA key or bring up wireless TLS.
        if (!bridge.isBinderAlive()) {
            return AdbControlResult.Failure(
                "local ADB TCP port $port is closed and Shizuku is not running; reactivate Shizuku via USB adb or enable ADB TCP once via USB",
            )
        }
        if (!bridge.hasPermission()) {
            bridge.maybeRequestPermission()
            return AdbControlResult.Failure("Shizuku permission is not granted to RevSSH (grant it in Shizuku and retry)")
        }

        val legacyForAuth = findOpenLegacyPort(port)
        if (legacyForAuth != null) {
            val ownKeyOk = try {
                transport.authorizeOwnKeyViaPkPrompt(legacyForAuth, bridge, timeoutMs = 6500L)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                false
            }
            if (ownKeyOk) {
                cachedLocalAuthOk = true
                val ch = tryOpenLegacyQuietly(legacyForAuth)
                    ?: return AdbControlResult.Failure("local legacy session closed right after key authorization")
                markSelfOperation()
                callServiceTolerant(ch, "tcpip:$port", 10_000L)
                if (waitForPortState(port, expectedOpen = true, timeoutMs = 12_000L)) {
                    return AdbControlResult.Success
                }
                return AdbControlResult.Failure("tcpip:$port did not produce a listening port within timeout")
            }
        }

        // Path 3: no legacy port open; try A_STLS via wireless debugging TLS (works iff App key already in adb_keys).
        val wifiTls = try {
            bridge.enableWifiTlsPort()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            -1
        }
        val candidateTls = (if (wifiTls > 0) wifiTls else null) ?: resolveTlsPortQuietly(2000L)
        if (candidateTls != null && candidateTls > 0 && sendTcpIpOverStls(candidateTls, port)) {
            if (waitForPortState(port, expectedOpen = true, timeoutMs = 12_000L)) {
                return AdbControlResult.Success
            }
        }

        return AdbControlResult.Failure(
            "cannot open local ADB TCP $port: App local ADB RSA key is not yet in device adb_keys. " +
                "Run one-time USB bootstrap 'adb tcpip $port' with phone connected, then retry enable once so RevSSH persists its key.",
        )
    }

    private suspend fun sendTcpIpOverStls(tlsPort: Int, port: Int): Boolean {
        val ch = try {
            transport.openStls(tlsPort)
        } catch (_: Throwable) {
            null
        } ?: return false
        markSelfOperation()
        callServiceTolerant(ch, "tcpip:$port", 10_000L)
        return true
    }

    private suspend fun callServiceTolerant(ch: AdbCommandChannel, service: String, timeoutMs: Long) {
        try {
            ch.callServiceBlocking(service, timeoutMs)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            // adbd restart closes socket mid-reply; caller verifies real port LISTEN state.
        } finally {
            runCatching { ch.close() }
        }
    }

    private fun tryOpenLegacyQuietly(port: Int): AdbCommandChannel? = try {
        transport.openLegacy(port, false)
    } catch (e: CancellationException) {
        throw e
    } catch (_: Throwable) {
        null
    }

    private fun findOpenLegacyPort(preferredPort: Int): Int? {
        val candidates = listOf(preferredPort, normalizedPort(stateStore.lastPort), DEFAULT_PORT)
            .distinct()
            .filter { it in MIN_PORT..MAX_PORT }
        return candidates.firstOrNull { safeProbe(it) }
    }

    private suspend fun resolveTlsPortQuietly(timeoutMs: Long): Int? = try {
        val fromMdns = tlsPortResolver.resolveTlsPort(timeoutMs)
        if (fromMdns != null && fromMdns > 0) fromMdns
        else {
            if (bridge.isBinderAlive() && bridge.hasPermission()) {
                val p = runCatching { bridge.getWirelessTlsPort() }.getOrDefault(-1)
                if (p > 0) p else null
            } else {
                null
            }
        }
    } catch (e: CancellationException) {
        throw e
    } catch (_: Throwable) {
        null
    }

    private suspend fun pollPairedKey(canonical: String, attempts: Int, intervalMs: Long): Boolean {
        for (i in 0 until attempts) {
            if (runCatching { bridge.isPubKeyPaired(canonical) }.getOrDefault(false)) return true
            sleep(intervalMs)
        }
        return false
    }

    private suspend fun waitForPortState(port: Int, expectedOpen: Boolean, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (safeProbe(port) == expectedOpen) return true
            sleep(100L)
        }
        return safeProbe(port) == expectedOpen
    }

    private fun safeProbe(port: Int): Boolean = runCatching { portProbe(port) }.getOrDefault(false)

    private fun normalizedPort(p: Int): Int = if (isValidPort(p)) p else DEFAULT_PORT

    companion object {
        const val MIN_PORT = 1024
        const val MAX_PORT = 65535
        const val DEFAULT_PORT = 5555
        const val HEALTH_POLL_INTERVAL_MS = 15_000L
        const val SELF_OP_SUPPRESS_MS = 30_000L

        fun isValidPort(port: Int): Boolean = port in MIN_PORT..MAX_PORT
    }
}
