package dev.revssh.android.service

/** Pure zero-write recents policy: read the persisted flag and apply idempotently. */
object RecentsExclusion {
    fun sync(readFlag: () -> Boolean, apply: (Boolean) -> Unit) {
        val exclude = runCatching { readFlag() }.getOrNull() ?: return
        runCatching { apply(exclude) }
    }
}
