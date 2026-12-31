package dev.revssh.android.tunnel

import net.schmizz.sshj.common.LoggerFactory
import net.schmizz.sshj.common.Message
import net.schmizz.sshj.common.SSHException
import net.schmizz.sshj.common.SSHPacket
import net.schmizz.sshj.connection.channel.OpenFailException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.Charset
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit

class ForwardTargetGuardTest {
    private class FakeForwardedChannel(
        private val channelTypeValue: String = "forwarded-tcpip",
        private val originIp: String = "10.99.88.77",
        private val sharedEvents: MutableList<String>? = null,
        channelIn: ByteArray = byteArrayOf(9, 8, 7, 6),
    ) : net.schmizz.sshj.connection.channel.Channel.Forwarded {
        private val ownEvents = mutableListOf<String>()
        private fun record(s: String) {
            ownEvents.add(s)
            sharedEvents?.add(s)
        }

        var confirmed = false
        var rejectedReason: OpenFailException.Reason? = null
        var closedFlag = false
        val channelWritesToPeer = ByteArrayOutputStream()
        private val inStream = ByteArrayInputStream(channelIn)

        override fun getType(): String = channelTypeValue

        override fun confirm() {
            confirmed = true
            record("confirm")
        }

        override fun getOriginatorIP(): String = originIp
        override fun getOriginatorPort(): Int = 12345

        override fun reject(reason: OpenFailException.Reason, message: String) {
            rejectedReason = reason
            record("reject")
        }

        override fun close() { closedFlag = true }
        override fun getAutoExpand(): Boolean = true
        override fun setAutoExpand(auto: Boolean) {}
        override fun getID(): Int = 1
        override fun getInputStream(): InputStream = inStream
        override fun getLocalMaxPacketSize(): Int = 32768
        override fun getLocalWinSize(): Long = 2097152L
        override fun getOutputStream(): OutputStream = channelWritesToPeer
        override fun getRecipient(): Int = 1
        override fun getRemoteCharset(): Charset = StandardCharsets.UTF_8
        override fun getRemoteMaxPacketSize(): Int = 32768
        override fun getRemoteWinSize(): Long = 2097152L
        override fun isOpen(): Boolean = !closedFlag
        override fun join() {}
        override fun join(millis: Long, unit: TimeUnit) {}
        override fun isEOF(): Boolean = inStream.available() == 0
        override fun getLoggerFactory(): LoggerFactory = LoggerFactory.DEFAULT
        override fun handle(message: Message, packet: SSHPacket) {}
        override fun notifyError(exception: SSHException) {}
    }

    private class RecordingSocket(
        private val events: MutableList<String>,
        toLocalChannel: ByteArray = byteArrayOf(1, 2, 3, 4, 5),
    ) : Socket() {
        private val sockIn = ByteArrayInputStream(toLocalChannel)
        val sockOut = ByteArrayOutputStream()
        var shutdownOutCalled = false

        override fun connect(endpoint: java.net.SocketAddress, timeout: Int) {
            events.add("connect:$endpoint")
        }

        override fun getInputStream(): InputStream = sockIn
        override fun getOutputStream(): OutputStream = sockOut
        override fun close() {}
        override fun shutdownOutput() { shutdownOutCalled = true }
        override fun shutdownInput() {}
        override fun isConnected(): Boolean = true
        override fun isClosed(): Boolean = false
    }

    @Test
    fun slotAddressValidatorEnforces127Dot1RangeAndPort2222() {
        assertTrue(SlotAddressValidator.isValidSlotAddr("127.0.1.1:2222"))
        assertTrue(SlotAddressValidator.isValidSlotAddr("127.0.1.254:2222"))
        val bad = listOf(
            "127.0.1.0:2222", "127.0.1.255:2222", "127.0.2.1:2222",
            "127.0.1.1:22", "127.0.1.1:2223", "127.0.1.1:2222\n", "127.0.1.1:2222 ",
            "0.0.0.0:2222", "10.0.0.1:2222", "127.0.1.1:2222extra",
        )
        for (s in bad) assertFalse("must reject $s", SlotAddressValidator.isValidSlotAddr(s))
        assertFalse(SlotAddressValidator.isValidSlotAddr(null))
        assertEquals("127.0.1.42", SlotAddressValidator.hostOf("127.0.1.42:2222"))
    }

    @Test
    fun slotOutputClassifierRejectsBannersWhitespaceAndNonSlotTargets() {
        val good = SlotOutputClassifier.classify(ExecOutcome(0, "127.0.1.9:2222\n", ""))
        assertTrue(good is SlotDecision.Assigned)
        assertEquals("127.0.1.9:2222", (good as SlotDecision.Assigned).slotAddr)

        val badOut = listOf(
            "banner line\n127.0.1.9:2222\n",
            "127.0.1.9:2222 extra\n",
            " 127.0.1.9:2222\n",
            "0.0.0.0:2222\n",
            "10.1.2.3:2222\n",
            "127.0.1.9:22\n",
            "",
        )
        for (s in badOut) assertTrue("must reject $s", SlotOutputClassifier.classify(ExecOutcome(0, s, "")) is SlotDecision.Error)
        assertTrue(SlotOutputClassifier.classify(ExecOutcome(1, "127.0.1.9:2222", "err")) is SlotDecision.Error)
        assertTrue(SlotOutputClassifier.classify(ExecOutcome(null, "127.0.1.9:2222", "", timedOut = true)) is SlotDecision.Error)
    }

    @Test
    fun forwardTargetGuardNeverProducesNonLoopbackLocalTarget() {
        val evilAddresses = listOf("198.51.100.7", "10.66.6.6", "0.0.0.0", "example.invalid", "127.0.0.2")
        for (evil in evilAddresses) {
            val reject = ForwardTargetGuard.checkChannel("forwarded-tcpip", evil, 2222, "127.0.1.5", 2222, 5555)
            assertFalse(reject.allow)
            assertEquals(null, reject.localTarget)
        }
        val ok = ForwardTargetGuard.checkChannel("forwarded-tcpip", "127.0.1.5", 2222, "127.0.1.5", 2222, 58444)
        assertTrue(ok.allow)
        assertNotNull(ok.localTarget)
        assertEquals("127.0.0.1", ok.localTarget!!.address!!.hostAddress)
        assertEquals(58444, ok.localTarget!!.port)

        assertFalse(ForwardTargetGuard.checkChannel("direct-tcpip", "127.0.1.5", 2222, "127.0.1.5", 2222, 5555).allow)
        assertFalse(ForwardTargetGuard.checkChannel("forwarded-tcpip", "127.0.1.5", 2223, "127.0.1.5", 2222, 5555).allow)
        assertFalse(ForwardTargetGuard.checkChannel("forwarded-tcpip", "127.0.1.5", 2222, "127.0.1.5", 2222, 0).allow)
    }

    @Test
    fun localLoopbackTargetAlwaysLiteralLoopback() {
        for (p in listOf(5555, 12345, 65535)) {
            val addr = ForwardTargetGuard.localLoopbackTarget(p)
            assertEquals("127.0.0.1", addr.address!!.hostAddress)
            assertEquals(p, addr.port)
        }
    }

    @Test
    fun listenerDialsHardcodedLoopbackNotOriginatorAndConfirmsAfterConnect() {
        val events = mutableListOf<String>()
        val fakeCh = FakeForwardedChannel(originIp = "198.51.100.200", sharedEvents = events)
        val targets = mutableListOf<InetSocketAddress>()
        var createdSock: RecordingSocket? = null
        val listener = LocalForwardTargetListener(
            adbPort = 56789,
            expectedSlotHost = "127.0.1.7",
            expectedSlotPort = 2222,
            socketOpener = { addr ->
                targets.add(addr)
                events.add("connect:$addr")
                RecordingSocket(events).also { createdSock = it }
            },
            parentForwardOf = { "127.0.1.7" to 2222 },
        )

        listener.gotConnect(fakeCh)

        assertEquals(1, targets.size)
        assertEquals("127.0.0.1", targets[0].address!!.hostAddress)
        assertEquals(56789, targets[0].port)
        assertTrue(events.first() == "connect:${targets[0]}")
        assertTrue(events.indexOf("confirm") > events.indexOfFirst { it.startsWith("connect:") })
        assertEquals(1, listener.acceptedConnections.get())
        assertTrue(fakeCh.confirmed)
        assertEquals(null, fakeCh.rejectedReason)
        // StreamCopier spawnDaemon runs on background threads: wait for both pumps to finish copying.
        val deadline = System.currentTimeMillis() + 3_000L
        while (System.currentTimeMillis() < deadline &&
            (fakeCh.channelWritesToPeer.size() < 5 || createdSock!!.sockOut.size() < 4)
        ) {
            Thread.sleep(10L)
        }
        assertTrue("Stream pump copied bytes in both directions: peer=${fakeCh.channelWritesToPeer.size()} local=${createdSock!!.sockOut.size()}",
            fakeCh.channelWritesToPeer.toByteArray().contentEquals(byteArrayOf(1, 2, 3, 4, 5)))
        assertTrue(createdSock!!.sockOut.toByteArray().contentEquals(byteArrayOf(9, 8, 7, 6)))
    }

    @Test
    fun listenerRejectsMismatchedSlotChannelWithoutDialingAnything() {
        var dialCount = 0
        val fakeCh = FakeForwardedChannel()
        val listener = LocalForwardTargetListener(
            adbPort = 5555,
            expectedSlotHost = "127.0.1.7",
            expectedSlotPort = 2222,
            socketOpener = { _ -> dialCount++; Socket() },
            parentForwardOf = { "198.51.100.99" to 2222 },
        )

        listener.gotConnect(fakeCh)
        assertEquals(0, dialCount)
        assertEquals(0, listener.acceptedConnections.get())
        assertFalse(fakeCh.confirmed)
        assertEquals(OpenFailException.Reason.ADMINISTRATIVELY_PROHIBITED, fakeCh.rejectedReason)
    }

    @Test
    fun listenerNeverConfirmsWhenLocalLoopbackConnectThrows() {
        val fakeCh = FakeForwardedChannel()
        val listener = LocalForwardTargetListener(
            adbPort = 5555,
            expectedSlotHost = "127.0.1.7",
            socketOpener = { _ -> throw java.net.ConnectException("simulated local connect refused") },
            parentForwardOf = { "127.0.1.7" to 2222 },
        )
        val result = runCatching { listener.gotConnect(fakeCh) }
        assertTrue(result.isFailure)
        assertFalse(fakeCh.confirmed)
        assertEquals(OpenFailException.Reason.CONNECT_FAILED, fakeCh.rejectedReason)
    }

    @Test
    fun listenerRejectsUnknownChannelTypeEvenIfSlotMatches() {
        var dialCount = 0
        val fakeCh = FakeForwardedChannel(channelTypeValue = "forwarded-streamlocal@openssh.com")
        val listener = LocalForwardTargetListener(
            adbPort = 5555,
            expectedSlotHost = "127.0.1.7",
            socketOpener = { _ -> dialCount++; Socket() },
            parentForwardOf = { "127.0.1.7" to 2222 },
        )
        listener.gotConnect(fakeCh)
        assertEquals(0, dialCount)
        assertFalse(fakeCh.confirmed)
    }
}
