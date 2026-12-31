package dev.revssh.android.tunnel

import dev.revssh.android.config.KnownHostsValidator
import dev.revssh.android.crypto.OpenSshEd25519
import dev.revssh.android.crypto.SshEd25519Wire
import net.schmizz.keepalive.KeepAliveProvider
import net.schmizz.keepalive.KeepAliveRunner
import net.schmizz.sshj.DefaultConfig
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.common.SecurityUtils
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.util.Base64
import java.util.Collections

class TunnelHostKeyAndKeyTest {
    private fun newEd25519Pair(): KeyPair {
        val bc = BouncyCastleSupport.ensureInstalled()
        val gen = KeyPairGenerator.getInstance("Ed25519", bc)
        return gen.generateKeyPair()
    }

    private fun newRsaPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("RSA")
        gen.initialize(2048)
        return gen.generateKeyPair()
    }

    @Test
    fun explicitBouncyCastleProviderInstanceServesKeyFactoryAndSignature() {
        val bc = BouncyCastleSupport.ensureInstalled()
        assertEquals("BC", bc.name)
        assertEquals("1.87", bc.version.toString())
        val providers = SecurityUtils::class.java.classLoader.let { java.security.Security.getProviders() }
        assertEquals(1, providers.indexOfFirst { it.name == "BC" } + 1)
        assertTrue(SecurityUtils.getKeyFactory("Ed25519").provider === bc)
        assertTrue(SecurityUtils.getSignature("Ed25519").provider === bc)
        // Idempotent second call keeps same instance and position.
        assertTrue(BouncyCastleSupport.ensureInstalled() === bc)
        assertEquals(1, java.security.Security.getProviders().indexOfFirst { it.name == "BC" } + 1)
    }

    @Test
    fun openSshKeyLoaderParsesRuntimeGeneratedKeyWithNoSiblingPub() {
        val id = OpenSshEd25519.generateIdentity()
        val kp = OpenSshKeyLoader.loadOpenSshKeyProvider(id.privateKeyOpenSsh)
        assertNotNull(kp.private)
        assertNotNull(kp.public)
        assertEquals("ssh-ed25519", kp.type.toString())
        val wireFromLoaded = Ed25519KeyWire.wire51Of(kp.public)
        assertEquals(51, wireFromLoaded?.size)
        assertEquals(id.publicKeyWireBase64, Base64.getEncoder().encodeToString(wireFromLoaded!!))
    }

    @Test
    fun openSshKeyLoaderRejectsGarbageAndTruncatedInputs() {
        val id = OpenSshEd25519.generateIdentity()
        val lines = id.privateKeyOpenSsh.replace("\r\n", "\n").trim().split("\n")
        val truncated = (listOf(lines[0]) + lines.drop(1).take(2)).joinToString("\n")
        val corrupted = id.privateKeyOpenSsh.replace("A", "B", ignoreCase = false).let {
            // Guarantee mutation actually changes base64 body char.
            id.privateKeyOpenSsh.replace(lines[1], "AAAA" + lines[1].substring(4))
        }
        assertTrue(runCatching { OpenSshKeyLoader.loadOpenSshKeyProvider("") }.isFailure)
        assertTrue(runCatching { OpenSshKeyLoader.loadOpenSshKeyProvider("not a key") }.isFailure)
        assertTrue(runCatching { OpenSshKeyLoader.loadOpenSshKeyProvider(truncated) }.isFailure)
        assertTrue(runCatching { OpenSshKeyLoader.loadOpenSshKeyProvider(corrupted) }.isFailure)
    }

    @Test
    fun runtimeEd25519Wire51EncodesToCanonical68CharBase64() {
        for (kp in listOf(newEd25519Pair(), newEd25519Pair())) {
            val wire = Ed25519KeyWire.wire51Of(kp.public)
            assertNotNull(wire)
            assertEquals(51, wire!!.size)
            val b64 = Ed25519KeyWire.canonicalB64FromWire(wire)
            assertTrue(Ed25519KeyWire.isCanonical68Base64(b64))
            assertEquals(68, b64.length)
            assertFalse(b64.contains("="))
            assertFalse(b64.contains("\n"))
            assertFalse(b64.contains("\r"))
            assertEquals(b64, Base64.getEncoder().encodeToString(wire))
        }
    }

    @Test
    fun canonical68Base64ValidatorRejectsNonCanonicalForms() {
        val wire = Ed25519KeyWire.wire51Of(newEd25519Pair().public)!!
        val good = Ed25519KeyWire.canonicalB64FromWire(wire)
        assertTrue(Ed25519KeyWire.isCanonical68Base64(good))
        assertFalse(Ed25519KeyWire.isCanonical68Base64(good.substring(0, 67)))
        assertFalse(Ed25519KeyWire.isCanonical68Base64(good + "="))
        assertFalse(Ed25519KeyWire.isCanonical68Base64(good.dropLast(4) + "===\n"))
        assertFalse(Ed25519KeyWire.isCanonical68Base64(" ".repeat(68)))
        assertFalse(Ed25519KeyWire.isCanonical68Base64("A".repeat(66) + "==" + "A"))
    }

    @Test
    fun pinnedVerifierAcceptsMatchingWireAndRejectsAllRedAnchors() {
        val kp = newEd25519Pair()
        val wire = Ed25519KeyWire.wire51Of(kp.public)!!
        val verifier = PinnedEd25519HostKeyVerifier(wire)

        assertTrue(verifier.verify("127.0.0.1", 22, kp.public))
        assertFalse(verifier.lastRejected)
        assertEquals(listOf("ssh-ed25519"), verifier.findExistingAlgorithms("127.0.0.1", 22))

        // Single bit flip in 32-byte public key body
        val otherKp = newEd25519Pair()
        assertFalse(verifier.verify("127.0.0.1", 22, otherKp.public))
        assertTrue(verifier.lastRejected)

        // Construct a distinct Ed25519 public key via JCA EdECPublicKeySpec with arbitrary y (< p).
        val tamperedPub = java.security.KeyFactory.getInstance("Ed25519")
            .generatePublic(
                java.security.spec.EdECPublicKeySpec(
                    java.security.spec.NamedParameterSpec.ED25519,
                    java.security.spec.EdECPoint(false, java.math.BigInteger.valueOf(123456789012345L)),
                ),
            )
        assertFalse(verifier.verify("127.0.0.1", 22, tamperedPub))

        // RSA key, null key must never pass an Ed25519 pin
        assertFalse(verifier.verify("127.0.0.1", 22, newRsaPair().public))
        assertFalse(verifier.verify("127.0.0.1", 22, null))
        assertTrue(verifier.verifyCalls.get() >= 5)
    }

    @Test
    fun pinnedVerifierConstructorRejectsMalformedWire() {
        assertTrue(runCatching { PinnedEd25519HostKeyVerifier(ByteArray(50)) }.isFailure)
        assertTrue(runCatching { PinnedEd25519HostKeyVerifier(ByteArray(52)) }.isFailure)
        assertTrue(runCatching { PinnedEd25519HostKeyVerifier(ByteArray(51) { 0 }) }.isFailure)
    }

    @Test
    fun fromKnownHostsLineUsesCanonicalHostWireOnly() {
        val wire = Ed25519KeyWire.wire51Of(newEd25519Pair().public)!!
        val b64 = Base64.getEncoder().encodeToString(wire)
        val line = "[host.example]:2222 ssh-ed25519 $b64"
        assertNotNull(KnownHostsValidator.extractWire(line))
        val v = PinnedEd25519HostKeyVerifier.fromKnownHostsLine(line)
        assertTrue(v.findExistingAlgorithms("x", 1).isNotEmpty())
        assertTrue(runCatching {
            PinnedEd25519HostKeyVerifier.fromKnownHostsLine("host ssh-rsa $b64")
        }.isFailure)
        assertTrue(runCatching {
            PinnedEd25519HostKeyVerifier.fromKnownHostsLine("$line\n$line")
        }.isFailure)
    }

    @Test
    fun sshjClientFactoryConfiguresKeepAliveBeforeConnect() {
        val wire = Ed25519KeyWire.wire51Of(newEd25519Pair().public)!!
        val client = SshjClientFactory.createClientWithKeepAlive(PinnedEd25519HostKeyVerifier(wire))

        val ka = client.connection.keepAlive
        assertTrue("keepAlive must be KeepAliveRunner, got ${ka.javaClass.name}", ka is KeepAliveRunner)
        assertEquals("KeepAliveRunner", ka.javaClass.simpleName)
        assertEquals(SshjClientFactory.KEEP_ALIVE_INTERVAL_SEC, ka.keepAliveInterval)
        assertEquals(5, ka.keepAliveInterval)
        assertTrue(ka.isEnabled)
        assertEquals(SshjClientFactory.KEEP_ALIVE_MAX_ALIVE_COUNT, (ka as KeepAliveRunner).maxAliveCount)
        assertEquals(2, ka.maxAliveCount)
        assertEquals("keepAlive thread must not be started before connect()", Thread.State.NEW, ka.state)
        assertEquals(SshjClientFactory.CONNECT_TIMEOUT_MS, client.connectTimeout)

        val defaultClient = SSHClient(DefaultConfig())
        assertFalse("stock DefaultConfig must differ from our KEEP_ALIVE config", defaultClient.connection.keepAlive.isEnabled)
        assertEquals("Heartbeater", defaultClient.connection.keepAlive.javaClass.simpleName)
    }

    @Test
    fun prepareClientUsesExplicitBcKeyProviderAndPinnedVerifier() {
        val id = OpenSshEd25519.generateIdentity()
        val hostWire = Ed25519KeyWire.wire51Of(newEd25519Pair().public)!!
        val prepared = SshjClientFactory.prepareClient(hostWire, id.privateKeyOpenSsh)
        assertEquals("ssh-ed25519", prepared.keyProvider.type.toString())
        assertEquals(5, prepared.client.connection.keepAlive.keepAliveInterval)
        assertTrue(prepared.verifier.verify("127.0.0.1", 22, newEd25519Pair().public).not())
        val bc = BouncyCastleSupport.ensureInstalled()
        assertEquals(bc, java.security.Security.getProvider("BC"))
        assertEquals(Collections.singletonList("ssh-ed25519"), prepared.verifier.findExistingAlgorithms("h", 22))
        // Ensure SHA256 helper matches T2 SshEd25519Wire
        assertEquals(SshEd25519Wire.fingerprint(hostWire), Ed25519KeyWire.fingerprintSha256(hostWire))
        assertNotNull(MessageDigest.getInstance("SHA-256").digest(hostWire))
    }

    @Test
    fun execWhitelistRejectsAnythingOutsideProtocol() {
        val b64 = Ed25519KeyWire.canonicalB64FromWire(Ed25519KeyWire.wire51Of(newEd25519Pair().public)!!)
        val goodEnroll = TunnelProtocolWhitelist.enrollCommand(b64)
        val tokens = goodEnroll.split(" ")
        assertEquals(3, tokens.size)
        assertEquals("enroll", tokens[0])
        assertEquals("ssh-ed25519", tokens[1])
        assertEquals(68, tokens[2].length)
        assertTrue(TunnelProtocolWhitelist.isAllowedExec(goodEnroll))
        assertTrue(TunnelProtocolWhitelist.isAllowedExec("get-slot"))

        val bad = listOf(
            "get-slot; id",
            " get-slot",
            "get-slot ",
            "enroll ssh-rsa $b64",
            "enroll  ssh-ed25519 $b64",
            "enroll ssh-ed25519 $b64 extra",
            "enroll ssh-ed25519 $b64\n",
            "sh",
            "ls",
            "",
        )
        for (cmd in bad) assertFalse("should reject: $cmd", TunnelProtocolWhitelist.isAllowedExec(cmd))

        val bareClient = SSHClient(DefaultConfig())
        val conn = SshjTunnelConnection(bareClient)
        assertTrue(runCatching { kotlinx.coroutines.runBlocking { conn.execNoPty("sh", 1000) } }.isFailure)
    }
}
