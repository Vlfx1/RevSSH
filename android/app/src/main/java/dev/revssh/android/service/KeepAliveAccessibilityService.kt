package dev.revssh.android.service

/**
 * Zero-privacy liveness anchor. It never reads window content, walks node
 * trees, receives third-party events or performs gestures/screenshots; the XML
 * pins packageNames to dev.revssh.android and all capability flags to false.
 */
class KeepAliveAccessibilityService : android.accessibilityservice.AccessibilityService() {
    override fun onAccessibilityEvent(event: android.view.accessibility.AccessibilityEvent?) {
        // Intentionally empty: liveness anchor only.
    }

    override fun onInterrupt() {
        // Intentionally empty.
    }
}
