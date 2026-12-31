package dev.revssh.android.service

enum class AlertKind {
    SHIZUKU_LOST,
    TUNNEL_DISCONNECTED,
}

enum class AlertDecision {
    EMIT,
    SUPPRESS_USER_STOPPED,
    SUPPRESS_CHANNEL_UNAVAILABLE,
    SUPPRESS_DEBOUNCE,
}

/**
 * Pure alert policy: user-initiated shutdown never raises a fault alert, and
 * repeated faults are debounced per kind. Delivery availability is checked
 * BEFORE consuming a debounce slot so a muted/unauthorized channel never burns
 * the quota; once the channel is restored the next fault is delivered
 * immediately.
 */
class AlertGate(
    private val debounceMs: Long = DEFAULT_DEBOUNCE_MS,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private val lastEmitMs = mutableMapOf<AlertKind, Long>()

    @Synchronized
    fun onEvent(kind: AlertKind, userInitiatedStop: Boolean = false): AlertDecision {
        if (userInitiatedStop) return AlertDecision.SUPPRESS_USER_STOPPED
        val now = clock()
        val last = lastEmitMs[kind]
        if (last != null && now >= last && now - last < debounceMs) {
            return AlertDecision.SUPPRESS_DEBOUNCE
        }
        lastEmitMs[kind] = now
        return AlertDecision.EMIT
    }

    @Synchronized
    fun reset() {
        lastEmitMs.clear()
    }

    companion object {
        const val DEFAULT_DEBOUNCE_MS = 60_000L
    }
}

/** Testable alert decision pipeline shared by the background monitor and notifier. */
class AlertPolicy(
    private val gate: AlertGate,
    private val canDeliver: () -> Boolean,
    private val deliver: (AlertKind) -> Unit,
) {
    fun notify(kind: AlertKind, userInitiatedStop: Boolean = false): AlertDecision {
        if (userInitiatedStop) return AlertDecision.SUPPRESS_USER_STOPPED
        if (!canDeliver()) return AlertDecision.SUPPRESS_CHANNEL_UNAVAILABLE
        val decision = gate.onEvent(kind, false)
        if (decision == AlertDecision.EMIT) deliver(kind)
        return decision
    }
}
