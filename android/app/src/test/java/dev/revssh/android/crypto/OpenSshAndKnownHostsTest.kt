package dev.revssh.android.crypto

import dev.revssh.android.config.KnownHostsValidator
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64

class OpenSshAndKnownHostsTest {
    private val dash5 = "-".repeat(5)
    private val beginLine = dash5 + "BEGIN OPENSSH PRIVATE KEY" + dash5
    private val endLine = dash5 + "END OPENSSH PRIVATE KEY" + dash5

    private fun decodeBody(pem: String): ByteArray {
        val lines = pem.trim().split("\n")
        return Base64.getDecoder().decode(lines.subList(1, lines.size - 1).joinToString(""))
    }

    private fun encodeBody(bytes: ByteArray): String {
        val b64 = Base64.getEncoder().encodeToString(bytes)
        return beginLine + "\n" + b64.chunked(70).joinToString("\n") + "\n" + endLine + "\n"
    }

    private fun expectInvalid(pem: String): String {
        try {
            OpenSshEd25519.validatePrivateKey(pem)
            fail("expected private key validation to fail")
            throw AssertionError()
        } catch (e: IllegalArgumentException) {
            return e.message ?: ""
        }
    }

    @Test
    fun generateIdentityProducesConsistentKeyAndFingerprint() {
        val identity = OpenSshEd25519.generateIdentity()
        val parsed = OpenSshEd25519.validatePrivateKey(identity.privateKeyOpenSsh)
        assertEquals(identity.fingerprint, parsed.fingerprint)
        assertEquals(identity.publicKeyWireBase64, SshEd25519Wire.encodeBase64(parsed.publicKeyWire))
        assertTrue(identity.fingerprint.startsWith("SHA256:"))
        assertEquals(51, SshEd25519Wire.decodeBase64Strict(identity.publicKeyWireBase64)!!.size)
        assertEquals(68, identity.publicKeyWireBase64.length)
    }

    @Test
    fun generatedKeysAreRandom() {
        val first = OpenSshEd25519.generateIdentity()
        val second = OpenSshEd25519.generateIdentity()
        assertTrue(first.fingerprint != second.fingerprint)
    }

    @Test
    fun rejectsWrongHeaderAndFooter() {
        val identity = OpenSshEd25519.generateIdentity()
        val wrongHeader = identity.privateKeyOpenSsh.replaceFirst(
            "BEGIN OPENSSH PRIVATE KEY",
            "BEGIN RSA PRIVATE KEY",
        )
        assertTrue(expectInvalid(wrongHeader).contains("header"))
        val wrongFooter = identity.privateKeyOpenSsh.replaceFirst(
            "END OPENSSH PRIVATE KEY",
            "END RSA PRIVATE KEY",
        )
        assertTrue(expectInvalid(wrongFooter).contains("footer"))
    }

    @Test
    fun rejectsTruncatedKey() {
        val identity = OpenSshEd25519.generateIdentity()
        val lines = identity.privateKeyOpenSsh.trim().split("\n")
        val truncated = (listOf(lines.first()) + lines.drop(1).dropLast(1)).joinToString("\n")
        assertTrue(expectInvalid(truncated).isNotEmpty())
    }

    @Test
    fun rejectsEncryptedPrivateKey() {
        val identity = OpenSshEd25519.generateIdentity()
        val bytes = decodeBody(identity.privateKeyOpenSsh)
        // openssh-key-v1 magic is 15 bytes, then uint32 cipher length + "none".
        val cipherStart = 15 + 4
        val encrypted = bytes.copyOf()
        "aes2".toByteArray(Charsets.US_ASCII).copyInto(encrypted, cipherStart)
        assertTrue(expectInvalid(encodeBody(encrypted)).contains("encrypted"))
    }

    @Test
    fun rejectsPublicKeyBlobMismatch() {
        val identity = OpenSshEd25519.generateIdentity()
        val bytes = decodeBody(identity.privateKeyOpenSsh)
        val wire = SshEd25519Wire.decodeBase64Strict(identity.publicKeyWireBase64)!!
        val index = indexOf(bytes, wire)
        assertTrue(index >= 0)
        val mutated = bytes.copyOf()
        mutated[index + wire.size - 1] = (mutated[index + wire.size - 1].toInt() xor 0x01).toByte()
        assertTrue(expectInvalid(encodeBody(mutated)).contains("mismatch"))
    }

    @Test
    fun rejectsTrailingDataAfterPrivateSection() {
        val identity = OpenSshEd25519.generateIdentity()
        val bytes = decodeBody(identity.privateKeyOpenSsh)
        val mutated = bytes + byteArrayOf(0x7F)
        assertTrue(expectInvalid(encodeBody(mutated)).contains("trailing"))
    }

    @Test
    fun rejectsNonBase64Body() {
        val identity = OpenSshEd25519.generateIdentity()
        val lines = identity.privateKeyOpenSsh.trim().split("\n")
        val bad = lines.toMutableList().also { it[1] = "!!!not-base64!!!" }.joinToString("\n")
        assertTrue(expectInvalid(bad).contains("base64"))
    }

    @Test
    fun wireBuildParseAndFingerprintMatchManualHash() {
        val pub = ByteArray(32) { (it * 7 + 3).toByte() }
        val wire = SshEd25519Wire.build(pub)
        assertEquals(51, wire.size)
        assertArrayEquals(pub, SshEd25519Wire.parse(wire))
        val digest = MessageDigest.getInstance("SHA-256").digest(wire)
        val expected = "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest)
        assertEquals(expected, SshEd25519Wire.fingerprint(wire))
    }

    @Test
    fun parseRejectsMalformedWire() {
        val pub = ByteArray(32) { it.toByte() }
        val wire = SshEd25519Wire.build(pub)
        assertNull(SshEd25519Wire.parse(wire.copyOf(50)))
        assertNull(SshEd25519Wire.parse(ByteArray(51)))
        val rsaType = "ssh-rsa".toByteArray(Charsets.US_ASCII)
        val wrongType = ByteArray(51)
        wrongType[3] = rsaType.size.toByte()
        rsaType.copyInto(wrongType, 4)
        wrongType[17] = 32
        pub.copyInto(wrongType, 19)
        assertNull(SshEd25519Wire.parse(wrongType))
    }

    @Test
    fun strictBase64RejectsWhitespaceAndInvalidChars() {
        val good = Base64.getEncoder().encodeToString(ByteArray(51) { it.toByte() })
        assertNotNull(SshEd25519Wire.decodeBase64Strict(good))
        assertNull(SshEd25519Wire.decodeBase64Strict(good + "\n"))
        assertNull(SshEd25519Wire.decodeBase64Strict("!!!!"))
    }

    @Test
    fun knownHostsAcceptsPort22HostAndBracketForms() {
        val identity = OpenSshEd25519.generateIdentity()
        val wire = identity.publicKeyWireBase64
        assertNull(KnownHostsValidator.validate("cloud.example.com", 22, "cloud.example.com ssh-ed25519 $wire"))
        assertNull(KnownHostsValidator.validate("cloud.example.com", 22, "[cloud.example.com]:22 ssh-ed25519 $wire"))
    }

    @Test
    fun knownHostsRequiresBracketHostPortForNon22() {
        val identity = OpenSshEd25519.generateIdentity()
        val wire = identity.publicKeyWireBase64
        assertNull(KnownHostsValidator.validate("cloud.example.com", 2222, "[cloud.example.com]:2222 ssh-ed25519 $wire"))
        assertNotNull(KnownHostsValidator.validate("cloud.example.com", 2222, "cloud.example.com ssh-ed25519 $wire"))
        assertNotNull(KnownHostsValidator.validate("cloud.example.com", 2222, "cloud.example.com:2222 ssh-ed25519 $wire"))
    }

    @Test
    fun knownHostsRejectsMalformedEntries() {
        val identity = OpenSshEd25519.generateIdentity()
        val wire = identity.publicKeyWireBase64
        assertNotNull(KnownHostsValidator.validate("cloud.example.com", 22, ""))
        assertNotNull(KnownHostsValidator.validate("cloud.example.com", 22, "# comment"))
        assertNotNull(KnownHostsValidator.validate("cloud.example.com", 22,
            "cloud.example.com ssh-ed25519 $wire\ncloud.example.com ssh-ed25519 $wire"))
        assertNotNull(KnownHostsValidator.validate("cloud.example.com", 22, "cloud.example.com ssh-rsa $wire"))
        assertNotNull(KnownHostsValidator.validate("cloud.example.com", 22, "cloud.example.com ssh-ed25519 AAAA"))
    }

    @Test
    fun knownHostsExtractWireReturnsCanonical51Bytes() {
        val identity = OpenSshEd25519.generateIdentity()
        val line = "cloud.example.com ssh-ed25519 ${identity.publicKeyWireBase64}"
        val wire = KnownHostsValidator.extractWire(line)
        assertNotNull(wire)
        assertEquals(51, wire!!.size)
        assertEquals(identity.fingerprint, SshEd25519Wire.fingerprint(wire))
        assertNull(KnownHostsValidator.extractWire("bad"))
    }

    private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }
}
