package dev.revssh.android.config

import dev.revssh.android.crypto.SshEd25519Wire

/**
 * Validates the canonical single-line OpenSSH known_hosts entry carried by the
 * bootstrap JSON: "<host-or-[host]:port> ssh-ed25519 <51-byte-wire-base64>".
 */
object KnownHostsValidator {
    fun validate(host: String, port: Int, text: String): String? {
        val lines = text.split('\n', '\r').map { it.trim() }.filter { it.isNotEmpty() }
        if (lines.size != 1) return "expected exactly one known_hosts line"
        val line = lines[0]
        if (line.startsWith("#")) return "comment line is not a host key entry"
        val parts = line.split(Regex("[ \\t]+"))
        if (parts.size != 3) return "expected '<host> ssh-ed25519 <base64>'"
        val expectedTokens = if (port == 22) {
            listOf(host, "[$host]:22")
        } else {
            listOf("[$host]:$port")
        }
        if (parts[0] !in expectedTokens) return "host token does not match configured host/port"
        if (parts[1] != SshEd25519Wire.KEY_TYPE) return "host key type must be ssh-ed25519"
        val blob = SshEd25519Wire.decodeBase64Strict(parts[2]) ?: return "host key is not valid base64"
        if (SshEd25519Wire.parse(blob) == null) return "host key is not a canonical ssh-ed25519 wire blob"
        return null
    }

    /** Returns the verified 51-byte wire blob, or null when the line is invalid. */
    fun extractWire(text: String): ByteArray? {
        val lines = text.split('\n', '\r').map { it.trim() }.filter { it.isNotEmpty() }
        if (lines.size != 1) return null
        val parts = lines[0].split(Regex("[ \\t]+"))
        if (parts.size != 3 || parts[1] != SshEd25519Wire.KEY_TYPE) return null
        val blob = SshEd25519Wire.decodeBase64Strict(parts[2]) ?: return null
        if (SshEd25519Wire.parse(blob) == null) return null
        return blob
    }
}
