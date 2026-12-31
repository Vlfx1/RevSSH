package dev.revssh.android.tunnel

import net.schmizz.sshj.common.IOUtils
import net.schmizz.sshj.common.StreamCopier
import net.schmizz.sshj.connection.channel.Channel
import net.schmizz.sshj.connection.channel.OpenFailException
import net.schmizz.sshj.connection.channel.SocketStreamCopyMonitor
import net.schmizz.sshj.connection.channel.forwarded.ConnectListener
import net.schmizz.sshj.connection.channel.forwarded.RemotePortForwarder
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

object SlotAddressValidator {
    const val SLOT_PORT = 2222
    private val SLOT_ADDR_RE = Regex("^127\\.0\\.1\\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4]):2222$")

    fun isValidSlotAddr(value: String?): Boolean = value != null && SLOT_ADDR_RE.matches(value)

    fun hostOf(slotAddr: String): String {
        require(isValidSlotAddr(slotAddr)) { "invalid slot address" }
        return slotAddr.substringBefore(':')
    }

    fun isValidLoopbackSlotHost(host: String): Boolean =
        host.startsWith("127.0.1.") && isValidSlotAddr("$host:$SLOT_PORT")
}

data class ForwardTargetDecision(
    val allow: Boolean,
    val localTarget: InetSocketAddress?,
    val reason: String,
)

object ForwardTargetGuard {
    const val LOOPBACK_IP = "127.0.0.1"
    const val DEFAULT_LOCAL_CONNECT_TIMEOUT_MS = 3_000

    /**
     * Always returns literal loopback 127.0.0.1:<adbPort>; takes NO remote address
     * parameter so a malicious channel cannot influence local dial destination.
     */
    fun localLoopbackTarget(adbPort: Int): InetSocketAddress {
        require(adbPort in 1..65535) { "adbPort out of range: $adbPort" }
        return InetSocketAddress(InetAddress.getByName(LOOPBACK_IP), adbPort)
    }

    /**
     * Validates forwarded-tcpip channel target matches the bound <slot>:2222 while
     * ALWAYS producing only literal 127.0.0.1:<adbPort> as local dial target.
     */
    fun checkChannel(
        channelType: String?,
        parentAddress: String?,
        parentPort: Int?,
        expectedSlotHost: String,
        expectedSlotPort: Int = SlotAddressValidator.SLOT_PORT,
        adbPort: Int,
    ): ForwardTargetDecision {
        if (adbPort !in 1..65535) {
            return ForwardTargetDecision(false, null, "adbPort invalid")
        }
        if (!SlotAddressValidator.isValidLoopbackSlotHost(expectedSlotHost) || expectedSlotPort != SlotAddressValidator.SLOT_PORT) {
            return ForwardTargetDecision(false, null, "expected slot invalid")
        }
        if (channelType != "forwarded-tcpip") {
            return ForwardTargetDecision(false, null, "unexpected channel type")
        }
        if (parentAddress != expectedSlotHost || parentPort != expectedSlotPort) {
            return ForwardTargetDecision(false, null, "channel target does not match bound slot")
        }
        return ForwardTargetDecision(true, localLoopbackTarget(adbPort), "ok")
    }
}

/**
 * ConnectListener for RemotePortForwarder that hard-pins local socket dialing to
 * 127.0.0.1:<adbPort>. Connects local socket BEFORE ch.confirm(); pumps both ways
 * with half-close propagation via halfCloseOnCloseOutputStream.
 */
class LocalForwardTargetListener(
    private val adbPort: Int,
    private val expectedSlotHost: String,
    private val expectedSlotPort: Int = SlotAddressValidator.SLOT_PORT,
    private val socketOpener: (InetSocketAddress) -> Socket = { addr ->
        val s = Socket()
        try {
            s.tcpNoDelay = true
            s.connect(addr, ForwardTargetGuard.DEFAULT_LOCAL_CONNECT_TIMEOUT_MS)
            s
        } catch (t: Throwable) {
            runCatching { s.close() }
            throw t
        }
    },
    private val onEvent: (String) -> Unit = {},
    private val parentForwardOf: (Channel.Forwarded) -> Pair<String, Int>? = { c ->
        (c as? RemotePortForwarder.ForwardedTCPIPChannel)?.parentForward?.let { it.address to it.port }
    },
) : ConnectListener {
    val acceptedConnections = AtomicInteger(0)

    @Throws(IOException::class)
    override fun gotConnect(ch: Channel.Forwarded) {
        val parentPair = parentForwardOf(ch)
        val decision = ForwardTargetGuard.checkChannel(
            channelType = ch.type,
            parentAddress = parentPair?.first,
            parentPort = parentPair?.second,
            expectedSlotHost = expectedSlotHost,
            expectedSlotPort = expectedSlotPort,
            adbPort = adbPort,
        )
        if (!decision.allow || decision.localTarget == null) {
            onEvent("rejected forwarded-tcpip channel: ${decision.reason}")
            try {
                ch.reject(OpenFailException.Reason.ADMINISTRATIVELY_PROHIBITED, "slot target mismatch")
            } catch (_: Exception) {
                runCatching { ch.close() }
            }
            return
        }

        val target: InetSocketAddress = decision.localTarget
        val local = try {
            socketOpener(target)
        } catch (t: Throwable) {
            onEvent("local loopback dial failed (${t.javaClass.simpleName}); channel not confirmed")
            runCatching { ch.reject(OpenFailException.Reason.CONNECT_FAILED, "local target unreachable") }
            runCatching { ch.close() }
            throw IOException("local loopback connect failed", t)
        }

        try {
            ch.confirm()
            acceptedConnections.incrementAndGet()
            val soc2chan = StreamCopier(local.getInputStream(), ch.outputStream, ch.loggerFactory)
                .bufSize(ch.remoteMaxPacketSize).spawnDaemon("soc2chan")
            val chan2soc = StreamCopier(ch.inputStream, IOUtils.halfCloseOnCloseOutputStream(local), ch.loggerFactory)
                .bufSize(ch.localMaxPacketSize).spawnDaemon("chan2soc")
            SocketStreamCopyMonitor.monitor(5, TimeUnit.SECONDS, chan2soc, soc2chan, ch, local)
        } catch (t: Throwable) {
            runCatching { local.close() }
            runCatching { ch.close() }
            onEvent("forwarded channel pump ended: ${t.javaClass.simpleName}")
        }
    }
}
