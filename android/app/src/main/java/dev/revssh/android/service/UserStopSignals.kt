package dev.revssh.android.service

/** Short-lived cross-component signal for user-initiated stop/disable actions. */
object UserStopSignals {
    @Volatile
    private var lastUserStopAt: Long = Long.MIN_VALUE

    fun markUserStop(nowMs: Long = System.currentTimeMillis()) {
        lastUserStopAt = nowMs
    }

    fun wasRecentUserStop(
        nowMs: Long = System.currentTimeMillis(),
        windowMs: Long = DEFAULT_WINDOW_MS,
    ): Boolean {
        val last = lastUserStopAt
        return last != Long.MIN_VALUE && nowMs >= last && nowMs - last <= windowMs
    }

    internal fun resetForTests() {
        lastUserStopAt = Long.MIN_VALUE
    }

    const val DEFAULT_WINDOW_MS = 30_000L
}
