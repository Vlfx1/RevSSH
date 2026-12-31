package dev.revssh.android.crypto

data class DeviceIdentity(
    val privateKeyOpenSsh: String,
    val publicKeyWireBase64: String,
    val fingerprint: String,
)
