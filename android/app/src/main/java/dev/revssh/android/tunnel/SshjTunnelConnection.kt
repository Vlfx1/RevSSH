package dev.revssh.android.tunnel

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.connection.channel.direct.Session
import net.schmizz.sshj.connection.channel.forwarded.RemotePortForwarder
import net.schmizz.sshj.userauth.UserAuthException
import java.io.InputStream
import java.util.concurrent.TimeUnit

/** Seam over SSHJ exec channel for pure JVM timeout tests. */
interface TunnelExecCommand {
    fun join(timeoutMs: Long, unit: TimeUnit)
    val exitStatus: Int?
    val inputStream: InputStream
    val errorStream: InputStream
    fun closeQuietly()
}

/** Seam over SSHJ session for pure JVM timeout tests. */
interface TunnelExecSession {
    fun exec(command: String): TunnelExecCommand
    fun closeQuietly()
}

/** Real SSHJ-backed TunnelConnection wrapping an authenticated device tunnel client. */
class SshjTunnelConnection(
    private val client: SSHClient,
    private val execSessionOpener: (() -> TunnelExecSession)? = null,
) : TunnelConnection {

    /** Only transport.isRunning() determines live connectivity (never auth flags). */
    override val isRunning: Boolean
        get() = try {
            client.transport.isRunning
        } catch (_: Throwable) {
            false
        }

    override suspend fun execNoPty(command: String, timeoutMs: Long): ExecOutcome {
        if (!TunnelProtocolWhitelist.isAllowedExec(command)) {
            throw IllegalArgumentException("exec command rejected by tunnel protocol whitelist")
        }
        return withContext(Dispatchers.IO) {
            val session = try {
                execSessionOpener?.invoke() ?: SshjExecSessionAdapter(client.startSession())
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                return@withContext ExecOutcome(null, "", "session open failed (${t.javaClass.simpleName})")
            }
            try {
                val cmd = try {
                    session.exec(command)
                } catch (e: CancellationException) {
                    throw e
                } catch (t: Throwable) {
                    return@withContext ExecOutcome(null, "", "exec start failed (${t.javaClass.simpleName})")
                }
                try {
                    cmd.join(timeoutMs, TimeUnit.MILLISECONDS)
                    val status = cmd.exitStatus
                    if (status == null) {
                        // Hard timeout: close command/session in finally WITHOUT reading non-EOF streams.
                        return@withContext ExecOutcome(
                            exitCode = null,
                            stdout = "",
                            stderr = "exec timed out without exit status after ${timeoutMs}ms",
                            timedOut = true,
                        )
                    }
                    val out = readCapped(cmd.inputStream, MAX_EXEC_OUTPUT_BYTES)
                    val err = readCapped(cmd.errorStream, MAX_EXEC_ERROR_BYTES)
                    ExecOutcome(
                        exitCode = status,
                        stdout = out,
                        stderr = err,
                        timedOut = false,
                    )
                } finally {
                    cmd.closeQuietly()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                ExecOutcome(null, "", "exec failed (${t.javaClass.simpleName})")
            } finally {
                session.closeQuietly()
            }
        }
    }

    override suspend fun bindSlotForward(slotHost: String, slotPort: Int, adbPort: Int): ForwardBindOutcome {
        if (slotPort != SlotAddressValidator.SLOT_PORT || !SlotAddressValidator.isValidLoopbackSlotHost(slotHost)) {
            return ForwardBindOutcome(false, errorClass = "IllegalArgumentException", errorDetail = "refusing non-slot bind address")
        }
        if (adbPort !in 1..65535) {
            return ForwardBindOutcome(false, errorClass = "IllegalArgumentException", errorDetail = "adbPort out of range")
        }
        return withContext(Dispatchers.IO) {
            val listener = LocalForwardTargetListener(
                adbPort = adbPort,
                expectedSlotHost = slotHost,
                expectedSlotPort = slotPort,
            )
            try {
                val fwd = RemotePortForwarder.Forward(slotHost, slotPort)
                val got = client.remotePortForwarder.bind(fwd, listener)
                val ok = got.address == slotHost && got.port == slotPort
                if (!ok) {
                    runCatching { client.remotePortForwarder.cancel(got) }
                }
                ForwardBindOutcome(
                    ok = ok,
                    address = got.address,
                    port = got.port,
                    errorClass = if (ok) null else "ForwardMismatch",
                    errorDetail = if (ok) null else "server returned different forward target",
                )
            } catch (t: Throwable) {
                ForwardBindOutcome(
                    ok = false,
                    errorClass = t.javaClass.simpleName,
                    errorDetail = (t.message ?: "").take(120),
                )
            }
        }
    }

    override fun close() {
        runCatching { client.disconnect() }
    }

    private fun readCapped(input: InputStream, maxBytes: Int): String {
        val buf = ByteArray(4096)
        val out = java.io.ByteArrayOutputStream()
        return try {
            while (out.size() < maxBytes) {
                val n = input.read(buf, 0, minOf(buf.size, maxBytes - out.size()))
                if (n < 0) break
                out.write(buf, 0, n)
            }
            out.toString(Charsets.UTF_8.name())
        } catch (_: Throwable) {
            out.toString(Charsets.UTF_8.name())
        }
    }

    companion object {
        private const val MAX_EXEC_OUTPUT_BYTES = 16 * 1024
        private const val MAX_EXEC_ERROR_BYTES = 16 * 1024
    }
}

/** Opens short-lived or persistent SSHJ connections with pinned host key verification. */
open class SshjTunnelConnectionFactory(
    private val connectTimeoutMs: Int = SshjClientFactory.CONNECT_TIMEOUT_MS,
) : TunnelConnectionFactory {

    override suspend fun connect(
        host: String,
        port: Int,
        user: String,
        privateKeyOpenSsh: String,
        expectedHostWire51: ByteArray,
    ): TunnelConnectResult {
        if (host.isBlank() || port !in 1..65535 || user.isBlank()) {
            return TunnelConnectResult.Failure("invalid host/port/user in tunnel config")
        }
        val prepared = try {
            SshjClientFactory.prepareClient(expectedHostWire51, privateKeyOpenSsh, connectTimeoutMs)
        } catch (t: Throwable) {
            return TunnelConnectResult.Failure("SSH key/provider init failed (${t.javaClass.simpleName})")
        }
        val client = prepared.client
        val verifier = prepared.verifier

        return withContext(Dispatchers.IO) {
            try {
                client.connect(host, port)
            } catch (t: Throwable) {
                closeClient(client)
                return@withContext classifyConnectFailure(t, verifier)
            }

            try {
                client.authPublickey(user, prepared.keyProvider)
            } catch (t: Throwable) {
                closeClient(client)
                return@withContext classifyAuthFailure(t)
            }

            val alive = try {
                client.transport.isRunning
            } catch (_: Throwable) {
                false
            }
            if (!alive) {
                closeClient(client)
                return@withContext TunnelConnectResult.Failure("transport not running after auth")
            }
            TunnelConnectResult.Connected(SshjTunnelConnection(client))
        }
    }

    private fun classifyConnectFailure(t: Throwable, verifier: PinnedEd25519HostKeyVerifier): TunnelConnectResult {
        if ((verifier.verifyCalls.get() > 0 && verifier.lastRejected) || containsHostKeyVerifyError(t)) {
            val detail = "host key mismatch (${t.javaClass.simpleName})"
            return TunnelConnectResult.HostKeyMismatch(detail)
        }
        return TunnelConnectResult.Failure("SSH connect failed (${t.javaClass.simpleName})")
    }

    private fun classifyAuthFailure(t: Throwable): TunnelConnectResult {
        var cur: Throwable? = t
        while (cur != null) {
            if (cur is UserAuthException) return TunnelConnectResult.AuthDenied("publickey authentication denied")
            cur = cur.cause
        }
        if (containsHostKeyVerifyError(t)) {
            return TunnelConnectResult.HostKeyMismatch("host key mismatch")
        }
        return TunnelConnectResult.Failure("SSH auth failed (${t.javaClass.simpleName})")
    }

    private fun containsHostKeyVerifyError(t: Throwable): Boolean {
        var cur: Throwable? = t
        var depth = 0
        while (cur != null && depth < 12) {
            val msg = cur.message
            if (msg != null && (msg.contains("Could not verify") || msg.contains("host key verification"))) return true
            cur = cur.cause
            depth++
        }
        return false
    }

    private fun closeClient(client: SSHClient) {
        runCatching { client.disconnect() }
    }
}

private class SshjExecSessionAdapter(private val session: Session) : TunnelExecSession {
    override fun exec(command: String): TunnelExecCommand = SshjExecCommandAdapter(session.exec(command))
    override fun closeQuietly() {
        runCatching { session.close() }
    }
}

private class SshjExecCommandAdapter(private val cmd: Session.Command) : TunnelExecCommand {
    override fun join(timeoutMs: Long, unit: TimeUnit) {
        cmd.join(timeoutMs, unit)
    }
    override val exitStatus: Int? get() = cmd.exitStatus
    override val inputStream: InputStream get() = cmd.inputStream
    override val errorStream: InputStream get() = cmd.errorStream
    override fun closeQuietly() {
        runCatching { cmd.close() }
    }
}
