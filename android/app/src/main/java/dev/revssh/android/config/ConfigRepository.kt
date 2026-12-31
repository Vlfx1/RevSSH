package dev.revssh.android.config

import dev.revssh.android.crypto.DeviceIdentity
import dev.revssh.android.crypto.EnvelopeStore
import dev.revssh.android.crypto.KeystoreCrypto
import dev.revssh.android.crypto.OpenSshEd25519
import dev.revssh.android.crypto.SshEd25519Wire
import org.json.JSONObject
import java.io.File

data class StoredConfig(
    val bootstrap: BootstrapConfig,
    val identity: DeviceIdentity,
)

sealed class LoadResult {
    data object Empty : LoadResult()
    data class Loaded(val config: StoredConfig) : LoadResult()
    data class IdentityOnly(val identity: DeviceIdentity) : LoadResult()
    data class Corrupt(val detail: String) : LoadResult()
}

sealed class ImportResult {
    data class Success(val config: StoredConfig, val identityPreserved: Boolean) : ImportResult()
    data class IdentityReset(val identity: DeviceIdentity, val bootstrapRequired: Boolean) : ImportResult()
    data class Failure(val detail: String) : ImportResult()
}

interface SlotCacheBackend {
    fun read(file: File): String?
    fun write(file: File, value: String)
    fun clear(file: File)
}

object FileSlotCacheBackend : SlotCacheBackend {
    override fun read(file: File): String? {
        if (!file.isFile) return null
        return file.readText(Charsets.UTF_8).trim().takeIf { it.isNotEmpty() }
    }

    override fun write(file: File, value: String) {
        file.parentFile?.mkdirs()
        file.writeText(value.trim() + "\n", Charsets.UTF_8)
    }

    override fun clear(file: File) {
        if (file.exists() && !file.delete()) {
            throw IllegalStateException("cannot clear slot cache")
        }
    }
}

class SlotCache(
    private val file: File,
    private val backend: SlotCacheBackend = FileSlotCacheBackend,
) {
    fun read(): String? = backend.read(file)
    fun write(value: String) = backend.write(file, value)
    fun clear() = backend.clear(file)
}

internal data class DecodedEnvelope(
    val bootstrap: BootstrapConfig?,
    val identity: DeviceIdentity,
)

internal object EnvelopeCodec {
    private const val FORMAT = 1

    fun encode(config: StoredConfig): String = encodePayload(config.bootstrap, config.identity)

    fun encodeIdentityOnly(identity: DeviceIdentity): String = encodePayload(null, identity)

    private fun encodePayload(bootstrap: BootstrapConfig?, identity: DeviceIdentity): String {
        val root = JSONObject()
            .put("format", FORMAT)
            .put("identity", identityJson(identity))
        if (bootstrap != null) root.put("bootstrap", bootstrapJson(bootstrap))
        return root.toString()
    }

    fun decode(bytes: ByteArray): DecodedEnvelope {
        val root = JSONObject(String(bytes, Charsets.UTF_8))
        require(root.getInt("format") == FORMAT) { "unsupported envelope format" }
        val identity = parseIdentity(root.getJSONObject("identity"))
        val bootstrap = if (root.has("bootstrap") && !root.isNull("bootstrap")) {
            val boot = root.getJSONObject("bootstrap")
            val parsed = BootstrapParser.parse(boot.toString())
            val ok = parsed as? ParseResult.Ok ?: throw IllegalArgumentException("envelope bootstrap invalid")
            ok.config
        } else {
            null
        }
        return DecodedEnvelope(bootstrap, identity)
    }

    private fun bootstrapJson(config: BootstrapConfig): JSONObject {
        val boot = JSONObject()
            .put("version", config.version)
            .put("host", config.host)
            .put("port", config.port)
            .put("user", config.user)
            .put("known_hosts", config.knownHosts)
            .put("fleet_key", config.fleetKey)
            .put("adb_port", config.adbPort)
        if (config.cloudAdbPubkey != null) {
            boot.put("cloud_adb_pubkey", config.cloudAdbPubkey)
        }
        return boot
    }

    private fun identityJson(identity: DeviceIdentity): JSONObject = JSONObject()
        .put("private_key", identity.privateKeyOpenSsh)
        .put("public_key_wire", identity.publicKeyWireBase64)
        .put("fingerprint", identity.fingerprint)

    private fun parseIdentity(id: JSONObject): DeviceIdentity {
        val privateKey = id.getString("private_key")
        val publicWire = id.getString("public_key_wire")
        val fingerprint = id.getString("fingerprint")
        val parsed = OpenSshEd25519.validatePrivateKey(privateKey)
        val wireBlob = SshEd25519Wire.decodeBase64Strict(publicWire)
            ?: throw IllegalArgumentException("envelope public key is not canonical base64")
        require(wireBlob.contentEquals(parsed.publicKeyWire)) { "envelope public key does not match private key" }
        require(SshEd25519Wire.fingerprint(wireBlob) == fingerprint) { "envelope fingerprint mismatch" }
        require(parsed.fingerprint == fingerprint) { "envelope fingerprint does not match public key" }
        return DeviceIdentity(privateKey, publicWire, fingerprint)
    }
}

class RevsshConfigRepository(
    private val crypto: KeystoreCrypto,
    private val store: EnvelopeStore,
    private val slotCache: SlotCache,
    private val identityGenerator: () -> DeviceIdentity = { OpenSshEd25519.generateIdentity() },
) {
    @Synchronized
    fun load(): LoadResult {
        val encrypted = try {
            store.read()
        } catch (e: Exception) {
            return LoadResult.Corrupt("config read failed: ${e.message ?: e.javaClass.simpleName}")
        } ?: return LoadResult.Empty
        return try {
            val plain = crypto.decrypt(encrypted, AAD)
            val decoded = try {
                EnvelopeCodec.decode(plain)
            } finally {
                plain.fill(0)
            }
            val bootstrap = decoded.bootstrap
            if (bootstrap == null) {
                LoadResult.IdentityOnly(decoded.identity)
            } else {
                LoadResult.Loaded(StoredConfig(bootstrap, decoded.identity))
            }
        } catch (e: Exception) {
            LoadResult.Corrupt(e.message ?: e.javaClass.simpleName)
        }
    }

    @Synchronized
    fun importBootstrap(config: BootstrapConfig): ImportResult {
        return try {
            val oldEnvelope = store.read()
            val oldSlot = slotCache.read()
            var identity: DeviceIdentity? = null
            var preserved = false
            if (oldEnvelope != null) {
                val decoded = try {
                    val plain = crypto.decrypt(oldEnvelope, AAD)
                    try {
                        EnvelopeCodec.decode(plain)
                    } finally {
                        plain.fill(0)
                    }
                } catch (_: Exception) {
                    // Explicit user import is allowed to recover from an
                    // unreadable/corrupt old envelope with a new identity.
                    null
                }
                if (decoded != null) {
                    identity = decoded.identity
                    preserved = true
                }
            }
            val chosen = identity ?: identityGenerator()
            writeStored(StoredConfig(config, chosen), preserved, oldEnvelope, oldSlot)
        } catch (e: Exception) {
            ImportResult.Failure(e.message ?: e.javaClass.simpleName)
        }
    }

    @Synchronized
    fun resetDeviceIdentity(): ImportResult {
        return try {
            val oldEnvelope = store.read()
            val oldSlot = slotCache.read()
            when (val result = load()) {
                is LoadResult.Loaded -> {
                    val stored = StoredConfig(result.config.bootstrap, identityGenerator())
                    writeStored(stored, identityPreserved = false, oldEnvelope, oldSlot)
                }
                is LoadResult.IdentityOnly -> {
                    val newIdentity = identityGenerator()
                    writeIdentityOnly(newIdentity, oldEnvelope, oldSlot)
                }
                is LoadResult.Corrupt -> {
                    val newIdentity = identityGenerator()
                    writeIdentityOnly(newIdentity, oldEnvelope, oldSlot)
                }
                LoadResult.Empty -> ImportResult.Failure("no existing config")
            }
        } catch (e: Exception) {
            ImportResult.Failure(e.message ?: e.javaClass.simpleName)
        }
    }

    private fun writeStored(
        stored: StoredConfig,
        identityPreserved: Boolean,
        oldEnvelope: ByteArray?,
        oldSlot: String?,
    ): ImportResult {
        val plainBytes = try {
            EnvelopeCodec.encode(stored).toByteArray(Charsets.UTF_8)
        } catch (e: Exception) {
            return ImportResult.Failure(e.message ?: e.javaClass.simpleName)
        }
        return try {
            val encrypted = crypto.encrypt(plainBytes, AAD)
            store.writeAtomic(encrypted)
            try {
                slotCache.clear()
            } catch (e: Exception) {
                rollbackEnvelope(oldEnvelope)
                rollbackSlotCache(oldSlot)
                return ImportResult.Failure(e.message ?: e.javaClass.simpleName)
            }
            ImportResult.Success(stored, identityPreserved)
        } catch (e: Exception) {
            rollbackEnvelope(oldEnvelope)
            rollbackSlotCache(oldSlot)
            ImportResult.Failure(e.message ?: e.javaClass.simpleName)
        } finally {
            plainBytes.fill(0)
        }
    }

    private fun writeIdentityOnly(
        identity: DeviceIdentity,
        oldEnvelope: ByteArray?,
        oldSlot: String?,
    ): ImportResult {
        val plainBytes = try {
            EnvelopeCodec.encodeIdentityOnly(identity).toByteArray(Charsets.UTF_8)
        } catch (e: Exception) {
            return ImportResult.Failure(e.message ?: e.javaClass.simpleName)
        }
        return try {
            val encrypted = crypto.encrypt(plainBytes, AAD)
            store.writeAtomic(encrypted)
            try {
                slotCache.clear()
            } catch (e: Exception) {
                rollbackEnvelope(oldEnvelope)
                rollbackSlotCache(oldSlot)
                return ImportResult.Failure(e.message ?: e.javaClass.simpleName)
            }
            ImportResult.IdentityReset(identity, bootstrapRequired = true)
        } catch (e: Exception) {
            rollbackEnvelope(oldEnvelope)
            rollbackSlotCache(oldSlot)
            ImportResult.Failure(e.message ?: e.javaClass.simpleName)
        } finally {
            plainBytes.fill(0)
        }
    }

    private fun rollbackEnvelope(oldEnvelope: ByteArray?) {
        try {
            if (oldEnvelope == null) {
                store.delete()
            } else {
                store.writeAtomic(oldEnvelope)
            }
        } catch (_: Exception) {
            // Best-effort restore; the original failure is returned to the caller.
        }
    }

    private fun rollbackSlotCache(oldSlot: String?) {
        try {
            if (oldSlot != null) {
                slotCache.write(oldSlot)
            } else {
                slotCache.clear()
            }
        } catch (_: Exception) {
            // Best-effort restore; the original failure is returned to the caller.
        }
    }

    companion object {
        internal val AAD = "revssh.android.envelope.v1".toByteArray(Charsets.UTF_8)
    }
}
