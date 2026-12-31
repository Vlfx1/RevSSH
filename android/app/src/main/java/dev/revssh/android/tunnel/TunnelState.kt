package dev.revssh.android.tunnel

sealed class TunnelState {
    data object Idle : TunnelState()
    data class PendingApproval(val fingerprint: String, val hint: String? = null) : TunnelState()
    data object Connecting : TunnelState()
    data class Connected(val slotAddr: String) : TunnelState()
    data class HostKeyMismatch(val detail: String) : TunnelState()
    data class Blacklisted(val detail: String) : TunnelState()
    data class Error(val detail: String) : TunnelState()
}

data class TunnelConfig(
    val host: String,
    val port: Int,
    val user: String,
    val knownHosts: String,
    val fleetKey: String,
    val adbPort: Int,
    val cloudAdbPubkey: String?,
    val devicePrivateKeyOpenSsh: String,
    val deviceFingerprint: String,
)
