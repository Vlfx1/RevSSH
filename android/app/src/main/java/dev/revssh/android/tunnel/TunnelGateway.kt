package dev.revssh.android.tunnel

data class ExecOutcome(
    val exitCode: Int?,
    val stdout: String,
    val stderr: String,
    val timedOut: Boolean = false,
)

data class ForwardBindOutcome(
    val ok: Boolean,
    val address: String? = null,
    val port: Int = -1,
    val errorClass: String? = null,
    val errorDetail: String? = null,
)

/** Authenticated SSH connection for the device tunnel (pure seam for JVM tests). */
interface TunnelConnection : AutoCloseable {
    /** Must reflect ONLY transport.isRunning(), never auth-state flags or stale forward lists. */
    val isRunning: Boolean

    suspend fun execNoPty(command: String, timeoutMs: Long): ExecOutcome

    suspend fun bindSlotForward(slotHost: String, slotPort: Int, adbPort: Int): ForwardBindOutcome

    override fun close()
}

sealed class TunnelConnectResult {
    data class Connected(val connection: TunnelConnection) : TunnelConnectResult()
    data class HostKeyMismatch(val detail: String) : TunnelConnectResult()
    data class AuthDenied(val detail: String) : TunnelConnectResult()
    data class Failure(val detail: String) : TunnelConnectResult()
}

interface TunnelConnectionFactory {
    suspend fun connect(
        host: String,
        port: Int,
        user: String,
        privateKeyOpenSsh: String,
        expectedHostWire51: ByteArray,
    ): TunnelConnectResult
}

interface TunnelSlotStore {
    fun read(): String?
    fun write(slotAddr: String)
    fun clear()
}

interface NetworkEpochSource : AutoCloseable {
    fun currentEpoch(): Long
    override fun close() {}

    companion object {
        val NOOP: NetworkEpochSource = object : NetworkEpochSource {
            override fun currentEpoch(): Long = 0L
        }
    }
}

/** Strict whitelist of the two non-PTY exec commands RevSSH tunnel is permitted to send. */
object TunnelProtocolWhitelist {
    const val GET_SLOT_COMMAND = "get-slot"
    private const val ENROLL_PREFIX = "enroll ssh-ed25519 "

    fun enrollCommand(deviceB64: String): String {
        require(Ed25519KeyWire.isCanonical68Base64(deviceB64)) { "device public key is not canonical 68-char base64" }
        return ENROLL_PREFIX + deviceB64
    }

    fun isAllowedExec(command: String): Boolean {
        if (command == GET_SLOT_COMMAND) return true
        if (!command.startsWith(ENROLL_PREFIX)) return false
        val b64 = command.substring(ENROLL_PREFIX.length)
        return Ed25519KeyWire.isCanonical68Base64(b64)
    }
}

sealed class EnrollDecision {
    data class Pending(val fingerprint: String) : EnrollDecision()
    data class Blacklisted(val detail: String) : EnrollDecision()
    data class RateLimited(val detail: String) : EnrollDecision()
    data class Rejected(val detail: String) : EnrollDecision()
}

object EnrollOutputClassifier {
    private val PENDING_RE = Regex("^PENDING (SHA256:[A-Za-z0-9+/]{43})$")

    fun classify(outcome: ExecOutcome, expectedLocalFingerprint: String): EnrollDecision {
        val err = outcome.stderr
        if (err.contains("key is blacklisted")) {
            return EnrollDecision.Blacklisted("key is blacklisted")
        }
        if (err.contains("rate limit")) {
            return EnrollDecision.RateLimited("enroll rate limit exceeded")
        }
        if (err.contains("capacity limit") || err.contains("pending capacity")) {
            return EnrollDecision.RateLimited("pending capacity limit reached")
        }
        if (outcome.timedOut) return EnrollDecision.Rejected("enroll timed out")
        if (outcome.exitCode != 0) {
            return EnrollDecision.Rejected("enroll rejected (exit=${outcome.exitCode})")
        }
        val normalized = outcome.stdout.replace("\r\n", "\n")
        val single = if (normalized.endsWith("\n")) normalized.dropLast(1) else normalized
        if (single.contains('\n') || single.contains('\r')) {
            return EnrollDecision.Rejected("enroll returned extra lines")
        }
        val m = PENDING_RE.matchEntire(single)
            ?: return EnrollDecision.Rejected("unexpected enroll response format")
        val fp = m.groupValues[1]
        if (fp != expectedLocalFingerprint) {
            return EnrollDecision.Rejected("enroll fingerprint does not match local device key")
        }
        return EnrollDecision.Pending(fp)
    }
}

sealed class SlotDecision {
    data class Assigned(val slotAddr: String) : SlotDecision()
    data class Error(val detail: String) : SlotDecision()
}

object SlotOutputClassifier {
    fun classify(outcome: ExecOutcome): SlotDecision {
        if (outcome.timedOut) return SlotDecision.Error("get-slot timed out")
        if (outcome.exitCode != 0) return SlotDecision.Error("get-slot command failed")
        var s = outcome.stdout
        if (s.endsWith("\n")) s = s.dropLast(1)
        if (s.endsWith("\r")) s = s.dropLast(1)
        if (s.isEmpty() || s.any { it.isWhitespace() }) {
            return SlotDecision.Error("get-slot output has whitespace/extra text")
        }
        if (!SlotAddressValidator.isValidSlotAddr(s)) {
            return SlotDecision.Error("get-slot slot address is not 127.0.1.N:2222")
        }
        return SlotDecision.Assigned(s)
    }
}
