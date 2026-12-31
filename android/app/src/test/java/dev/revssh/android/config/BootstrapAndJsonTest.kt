package dev.revssh.android.config

import dev.revssh.android.crypto.OpenSshEd25519
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class BootstrapAndJsonTest {
    private val fleetIdentity by lazy { OpenSshEd25519.generateIdentity() }
    private val hostIdentity by lazy { OpenSshEd25519.generateIdentity() }

    private fun knownHosts(host: String = HOST, port: Int = 22): String {
        val token = if (port == 22) host else "[$host]:$port"
        return "$token ssh-ed25519 ${hostIdentity.publicKeyWireBase64}"
    }

    private fun baseJsonObject(): JSONObject = JSONObject()
        .put("host", HOST)
        .put("known_hosts", knownHosts())
        .put("fleet_key", fleetIdentity.privateKeyOpenSsh)

    private fun validRaw(): String = baseJsonObject().toString()

    private fun rejected(raw: String): String {
        val result = BootstrapParser.parse(raw)
        assertTrue("expected rejection, got $result", result is ParseResult.Rejected)
        return (result as ParseResult.Rejected).message
    }

    private fun accepted(raw: String): BootstrapConfig {
        val result = BootstrapParser.parse(raw)
        assertTrue("expected acceptance, got $result", result is ParseResult.Ok)
        return (result as ParseResult.Ok).config
    }

    @Test
    fun defaultsAreAppliedWhenOptionalFieldsAreOmitted() {
        val config = accepted(validRaw())
        assertEquals(1, config.version)
        assertEquals(22, config.port)
        assertEquals("tunnel-r", config.user)
        assertEquals(5555, config.adbPort)
        assertEquals(null, config.cloudAdbPubkey)
    }

    @Test
    fun explicitWhitelistedFieldsParse() {
        val cloudPub = Base64.getEncoder().encodeToString(ByteArray(128) { it.toByte() })
        val raw = baseJsonObject()
            .put("version", 1)
            .put("port", 2222)
            .put("user", "tunnel-r")
            .put("known_hosts", knownHosts(HOST, 2222))
            .put("adb_port", 15555)
            .put("cloud_adb_pubkey", cloudPub)
            .toString()
        val config = accepted(raw)
        assertEquals(2222, config.port)
        assertEquals(15555, config.adbPort)
        assertEquals(cloudPub, config.cloudAdbPubkey)
    }

    @Test
    fun rejectsPayloadOver64KiB() {
        val raw = validRaw() + " ".repeat(BootstrapParser.MAX_BYTES + 1)
        assertTrue(rejected(raw).contains("64KiB"))
    }

    @Test
    fun rejectsUnknownKey() {
        val raw = baseJsonObject().put("extra", 1).toString()
        assertTrue(rejected(raw).contains("unknown key"))
    }

    @Test
    fun rejectsDuplicateKey() {
        val raw = """{"host":"a.example","host":"b.example"}"""
        assertTrue(rejected(raw).contains("duplicate key"))
    }

    @Test
    fun rejectsTrailingData() {
        assertTrue(rejected(validRaw() + " {}").contains("trailing data"))
    }

    @Test
    fun rejectsNestedObject() {
        assertTrue(rejected("""{"host":{"x":"y"}}""").contains("nested"))
    }

    @Test
    fun rejectsArrayValue() {
        assertTrue(rejected("""{"host":["x"]}""").contains("array"))
    }

    @Test
    fun rejectsInvalidEscape() {
        assertTrue(rejected("""{"host":"bad\q"}""").contains("escape"))
    }

    @Test
    fun rejectsUnescapedControlCharacter() {
        val raw = "{\"host\":\"a\u0001b\"}"
        assertTrue(rejected(raw).contains("control"))
    }

    @Test
    fun rejectsLeadingZeroNumber() {
        val manual = validRaw().replaceFirst("{", "{\"adb_port\":0555,")
        assertTrue(rejected(manual).isNotEmpty())
    }

    @Test
    fun rejectsNonTunnelUser() {
        val raw = baseJsonObject().put("user", "root").toString()
        assertTrue(rejected(raw).contains("user must be"))
    }

    @Test
    fun rejectsMissingHost() {
        val raw = JSONObject()
            .put("known_hosts", knownHosts())
            .put("fleet_key", fleetIdentity.privateKeyOpenSsh)
            .toString()
        assertTrue(rejected(raw).contains("host"))
    }

    @Test
    fun rejectsInvalidHost() {
        assertTrue(rejected(baseJsonObject().put("host", "bad host").toString()).contains("host"))
        assertTrue(rejected(baseJsonObject().put("host", "-bad.example").toString()).contains("host"))
        assertTrue(rejected(baseJsonObject().put("host", "exämple.com").toString()).contains("host"))
    }

    @Test
    fun rejectsOutOfRangeAndNonIntegerPorts() {
        assertTrue(rejected(baseJsonObject().put("port", 0).toString()).contains("port"))
        assertTrue(rejected(baseJsonObject().put("port", 70000).toString()).contains("port"))
        val manual = validRaw().replaceFirst("{", "{\"port\":22.5,")
        assertTrue(rejected(manual).contains("port"))
    }

    @Test
    fun rejectsUnsupportedVersion() {
        assertTrue(rejected(baseJsonObject().put("version", 2).toString()).contains("version"))
        assertTrue(rejected(baseJsonObject().put("version", "1").toString()).contains("version"))
    }

    @Test
    fun rejectsBadKnownHostsVariants() {
        assertTrue(rejected(baseJsonObject().put("known_hosts", knownHosts("other.example")).toString())
            .contains("host token"))
        assertTrue(rejected(baseJsonObject().put("known_hosts", "cloud.example.com ssh-rsa AAAA").toString())
            .contains("known_hosts"))
        val blob = Base64.getEncoder().encodeToString(ByteArray(51))
        assertTrue(rejected(baseJsonObject().put("known_hosts", "$HOST ssh-ed25519 $blob").toString())
            .contains("known_hosts"))
        val missing = JSONObject().put("host", HOST).put("fleet_key", fleetIdentity.privateKeyOpenSsh).toString()
        assertTrue(rejected(missing).contains("known_hosts"))
    }

    @Test
    fun rejectsBadFleetKeyAndMissingFleetKey() {
        assertTrue(rejected(baseJsonObject().put("fleet_key", "not a key").toString())
            .contains("fleet_key"))
        val missing = JSONObject().put("host", HOST).put("known_hosts", knownHosts()).toString()
        assertTrue(rejected(missing).contains("fleet_key"))
    }

    @Test
    fun validatesAdbPortRangeAndBoundaries() {
        assertTrue(rejected(baseJsonObject().put("adb_port", 1023).toString()).contains("adb_port"))
        assertTrue(rejected(baseJsonObject().put("adb_port", 65536).toString()).contains("adb_port"))
        assertEquals(1024, accepted(baseJsonObject().put("adb_port", 1024).toString()).adbPort)
        assertEquals(65535, accepted(baseJsonObject().put("adb_port", 65535).toString()).adbPort)
    }

    @Test
    fun validatesCloudAdbPubkeyOptionalString() {
        assertTrue(rejected(baseJsonObject().put("cloud_adb_pubkey", "short").toString())
            .contains("cloud_adb_pubkey"))
        assertTrue(rejected(baseJsonObject().put("cloud_adb_pubkey", "A".repeat(80) + " ").toString())
            .contains("cloud_adb_pubkey"))
        val nullCase = baseJsonObject().put("cloud_adb_pubkey", JSONObject.NULL).toString()
        assertEquals(null, accepted(nullCase).cloudAdbPubkey)
    }

    private companion object {
        const val HOST = "cloud.example.com"
    }
}
