package dev.revssh.android.config

data class BootstrapConfig(
    val version: Int,
    val host: String,
    val port: Int,
    val user: String,
    val knownHosts: String,
    val fleetKey: String,
    val adbPort: Int,
    val cloudAdbPubkey: String?,
)

sealed class ParseResult {
    data class Ok(val config: BootstrapConfig) : ParseResult()
    data class Rejected(val message: String) : ParseResult()
}

/** Strict single-JSON bootstrap parser (64 KiB cap, whitelist keys, no trailing data). */
object BootstrapParser {
    const val MAX_BYTES = 64 * 1024
    const val DEFAULT_PORT = 22
    const val DEFAULT_ADB_PORT = 5555
    const val TUNNEL_USER = "tunnel-r"

    private val allowedKeys = setOf(
        "version", "host", "port", "user", "known_hosts", "fleet_key", "adb_port", "cloud_adb_pubkey",
    )

    fun parse(raw: String): ParseResult {
        if (raw.toByteArray(Charsets.UTF_8).size > MAX_BYTES) {
            return ParseResult.Rejected("bootstrap JSON exceeds 64KiB")
        }
        val obj = try {
            JsonReader(raw).readObject()
        } catch (e: IllegalArgumentException) {
            return ParseResult.Rejected("invalid JSON: ${e.message}")
        }
        for (key in obj.keys) {
            if (key !in allowedKeys) return ParseResult.Rejected("unknown key '$key'")
        }

        val version = when (val v = obj["version"]) {
            null -> 1
            is JsonValue.Num -> parseInt(v.raw) ?: return ParseResult.Rejected("version must be an integer")
            else -> return ParseResult.Rejected("version must be an integer")
        }
        if (version != 1) return ParseResult.Rejected("unsupported version $version")

        val host = when (val v = obj["host"]) {
            is JsonValue.Str -> v.value
            else -> return ParseResult.Rejected("host is required")
        }
        validateHost(host)?.let { return ParseResult.Rejected("host: $it") }

        val port = when (val v = obj["port"]) {
            null -> DEFAULT_PORT
            is JsonValue.Num -> parseInt(v.raw) ?: return ParseResult.Rejected("port must be an integer")
            else -> return ParseResult.Rejected("port must be an integer")
        }
        if (port !in 1..65535) return ParseResult.Rejected("port out of range 1..65535")

        val user = when (val v = obj["user"]) {
            null -> TUNNEL_USER
            is JsonValue.Str -> v.value
            else -> return ParseResult.Rejected("user must be a string")
        }
        if (user != TUNNEL_USER) return ParseResult.Rejected("user must be '$TUNNEL_USER'")

        val knownHosts = when (val v = obj["known_hosts"]) {
            is JsonValue.Str -> v.value
            else -> return ParseResult.Rejected("known_hosts is required")
        }
        KnownHostsValidator.validate(host, port, knownHosts)?.let {
            return ParseResult.Rejected("known_hosts: $it")
        }

        val fleetKey = when (val v = obj["fleet_key"]) {
            is JsonValue.Str -> v.value
            else -> return ParseResult.Rejected("fleet_key is required")
        }
        try {
            dev.revssh.android.crypto.OpenSshEd25519.validatePrivateKey(fleetKey)
        } catch (e: IllegalArgumentException) {
            return ParseResult.Rejected("fleet_key: ${e.message}")
        }

        val adbPort = when (val v = obj["adb_port"]) {
            null -> DEFAULT_ADB_PORT
            is JsonValue.Num -> parseInt(v.raw) ?: return ParseResult.Rejected("adb_port must be an integer")
            else -> return ParseResult.Rejected("adb_port must be an integer")
        }
        if (adbPort !in 1024..65535) return ParseResult.Rejected("adb_port out of range 1024..65535")

        val cloudAdbPubkey = when (val v = obj["cloud_adb_pubkey"]) {
            null, JsonValue.Null -> null
            is JsonValue.Str -> {
                val pub = v.value
                if (pub.isEmpty() || pub.length !in 64..4096) {
                    return ParseResult.Rejected("cloud_adb_pubkey length is invalid")
                }
                if (pub.any { it.isWhitespace() } || !pub.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                    return ParseResult.Rejected("cloud_adb_pubkey must be a single base64 string")
                }
                val decoded = try {
                    java.util.Base64.getDecoder().decode(pub)
                } catch (_: IllegalArgumentException) {
                    return ParseResult.Rejected("cloud_adb_pubkey is not valid base64")
                }
                if (decoded.isEmpty()) return ParseResult.Rejected("cloud_adb_pubkey is not valid base64")
                pub
            }
            else -> return ParseResult.Rejected("cloud_adb_pubkey must be a string")
        }

        return ParseResult.Ok(
            BootstrapConfig(
                version = version,
                host = host,
                port = port,
                user = user,
                knownHosts = knownHosts,
                fleetKey = fleetKey,
                adbPort = adbPort,
                cloudAdbPubkey = cloudAdbPubkey,
            )
        )
    }

    private fun parseInt(raw: String): Int? {
        if (!Regex("^[0-9]{1,5}$").matches(raw)) return null
        return raw.toIntOrNull()
    }

    private fun validateHost(host: String): String? {
        if (host.isEmpty()) return "is empty"
        if (host.length > 253) return "is too long"
        if (host.any { it.code < 0x20 || it.code == 0x7F }) return "contains invalid characters"
        if (!host.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '.' || it == '-' || it == '_' || it == ':' }) {
            return "contains invalid characters"
        }
        if (host.startsWith(".") || host.endsWith(".") || host.startsWith("-") || host.endsWith("-")) {
            return "has invalid leading or trailing character"
        }
        return null
    }
}
