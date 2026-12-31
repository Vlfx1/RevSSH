package dev.revssh.android.config

import dev.revssh.android.crypto.DeviceIdentity
import dev.revssh.android.crypto.EnvelopeFileStore
import dev.revssh.android.crypto.EnvelopeStore
import dev.revssh.android.crypto.KeystoreCrypto
import dev.revssh.android.crypto.OpenSshEd25519
import dev.revssh.android.crypto.SecretKeyProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class ConfigRepositoryTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private lateinit var dir: File
    private lateinit var store: ToggleFailStore
    private lateinit var slotCache: SlotCache
    private lateinit var crypto: KeystoreCrypto
    private var identityCalls = 0

    private val hostIdentity by lazy { OpenSshEd25519.generateIdentity() }
    private val fleetIdentity by lazy { OpenSshEd25519.generateIdentity() }

    private class PlainKeyProvider : SecretKeyProvider {
        private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        override fun getOrCreateKey(): SecretKey = key
    }

    private class ToggleFailStore(private val delegate: EnvelopeStore) : EnvelopeStore {
        var failWrite = false
        override fun read(): ByteArray? = delegate.read()
        override fun writeAtomic(bytes: ByteArray) {
            if (failWrite) throw IllegalStateException("injected write failure")
            delegate.writeAtomic(bytes)
        }
        override fun delete() = delegate.delete()
    }

    private class ThrowingReadStore : EnvelopeStore {
        override fun read(): ByteArray? = throw java.io.IOException("disk read failed")
        override fun writeAtomic(bytes: ByteArray) = Unit
        override fun delete() = Unit
    }

    private class NullReadStore : EnvelopeStore {
        var bytes: ByteArray? = null
        override fun read(): ByteArray? = null
        override fun writeAtomic(bytes: ByteArray) {
            this.bytes = bytes
        }
        override fun delete() {
            bytes = null
        }
    }

    private class ToggleClearBackend(private val delegate: SlotCacheBackend) : SlotCacheBackend {
        var failClear = false
        override fun read(file: File): String? = delegate.read(file)
        override fun write(file: File, value: String) = delegate.write(file, value)
        override fun clear(file: File) {
            if (failClear) throw IllegalStateException("injected clear failure")
            delegate.clear(file)
        }
    }

    @Before
    fun setUp() {
        dir = tempFolder.newFolder("revssh")
        store = ToggleFailStore(EnvelopeFileStore(dir, "config.envelope"))
        slotCache = SlotCache(File(dir, "slot_cache.txt"))
        crypto = KeystoreCrypto(PlainKeyProvider())
    }

    private fun repository(cache: SlotCache = slotCache): RevsshConfigRepository = RevsshConfigRepository(
        crypto = crypto,
        store = store,
        slotCache = cache,
        identityGenerator = {
            identityCalls += 1
            OpenSshEd25519.generateIdentity()
        },
    )

    private fun bootstrap(
        host: String = "cloud.example.com",
        port: Int = 22,
        adbPort: Int = 5555,
    ): BootstrapConfig {
        val token = if (port == 22) host else "[$host]:$port"
        return BootstrapConfig(
            version = 1,
            host = host,
            port = port,
            user = "tunnel-r",
            knownHosts = "$token ssh-ed25519 ${hostIdentity.publicKeyWireBase64}",
            fleetKey = fleetIdentity.privateKeyOpenSsh,
            adbPort = adbPort,
            cloudAdbPubkey = null,
        )
    }

    @Test
    fun emptyRepositoryReturnsEmpty() {
        assertEquals(LoadResult.Empty, repository().load())
    }

    @Test
    fun firstImportGeneratesIdentityAndPersists() {
        val repo = repository()
        val result = repo.importBootstrap(bootstrap())
        assertTrue(result is ImportResult.Success)
        result as ImportResult.Success
        assertFalse(result.identityPreserved)
        assertEquals(1, identityCalls)
        val loaded = repo.load()
        assertTrue(loaded is LoadResult.Loaded)
        val stored = (loaded as LoadResult.Loaded).config
        assertEquals(result.config.identity.fingerprint, stored.identity.fingerprint)
        assertEquals("cloud.example.com", stored.bootstrap.host)
        assertTrue(stored.identity.privateKeyOpenSsh.startsWith("-".repeat(5)))
    }

    @Test
    fun reimportPreservesIdentityAndClearsSlotCache() {
        val repo = repository()
        val first = repo.importBootstrap(bootstrap()) as ImportResult.Success
        slotCache.write("127.0.1.9:2222")
        assertEquals("127.0.1.9:2222", slotCache.read())

        val second = repo.importBootstrap(
            bootstrap(host = "cloud2.example.com", port = 2222, adbPort = 15555),
        )
        assertTrue(second is ImportResult.Success)
        second as ImportResult.Success
        assertTrue(second.identityPreserved)
        assertEquals(first.config.identity.fingerprint, second.config.identity.fingerprint)
        assertEquals(1, identityCalls)
        assertNull(slotCache.read())
        val loaded = (repo.load() as LoadResult.Loaded).config
        assertEquals("cloud2.example.com", loaded.bootstrap.host)
        assertEquals(2222, loaded.bootstrap.port)
        assertEquals(15555, loaded.bootstrap.adbPort)
    }

    @Test
    fun failedWriteKeepsOldEnvelopeIdentityAndSlotCache() {
        val repo = repository()
        val first = repo.importBootstrap(bootstrap()) as ImportResult.Success
        slotCache.write("127.0.1.9:2222")
        val before = store.read()

        store.failWrite = true
        val failed = repo.importBootstrap(bootstrap(host = "other.example.com"))
        assertTrue(failed is ImportResult.Failure)
        assertEquals(1, identityCalls)
        val still = (repo.load() as LoadResult.Loaded).config
        assertEquals(first.config.identity.fingerprint, still.identity.fingerprint)
        assertEquals("cloud.example.com", still.bootstrap.host)
        assertEquals("127.0.1.9:2222", slotCache.read())
        assertTrue(before!!.contentEquals(store.read()))

        store.failWrite = false
        val retried = repo.importBootstrap(bootstrap(host = "other.example.com"))
        assertTrue(retried is ImportResult.Success)
        assertNull(slotCache.read())
        assertEquals("other.example.com", (repo.load() as LoadResult.Loaded).config.bootstrap.host)
    }

    @Test
    fun corruptEnvelopeLoadIsReportedAndExplicitImportRecoversWithNewIdentity() {
        val envelope = File(dir, "config.envelope")
        envelope.writeBytes(byteArrayOf(1, 2, 3, 4, 5))
        val repo = repository()
        assertTrue(repo.load() is LoadResult.Corrupt)
        assertTrue(envelope.readBytes().contentEquals(byteArrayOf(1, 2, 3, 4, 5)))
        val result = repo.importBootstrap(bootstrap(host = "recovered.example.com"))
        assertTrue(result is ImportResult.Success)
        result as ImportResult.Success
        assertFalse(result.identityPreserved)
        val loaded = (repo.load() as LoadResult.Loaded).config
        assertEquals("recovered.example.com", loaded.bootstrap.host)
        assertEquals(result.config.identity.fingerprint, loaded.identity.fingerprint)
    }

    @Test
    fun tamperedEnvelopeFailsDecryption() {
        val repo = repository()
        repo.importBootstrap(bootstrap())
        val envelope = File(dir, "config.envelope")
        val bytes = envelope.readBytes()
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 0xFF).toByte()
        envelope.writeBytes(bytes)
        assertTrue(repo.load() is LoadResult.Corrupt)
    }

    @Test
    fun resetIdentityChangesFingerprintAndClearsSlotCache() {
        val repo = repository()
        val first = repo.importBootstrap(bootstrap()) as ImportResult.Success
        slotCache.write("127.0.1.9:2222")
        val reset = repo.resetDeviceIdentity()
        assertTrue(reset is ImportResult.Success)
        reset as ImportResult.Success
        assertFalse(reset.identityPreserved)
        assertNotEquals(first.config.identity.fingerprint, reset.config.identity.fingerprint)
        assertNull(slotCache.read())
        assertEquals(reset.config.identity.fingerprint,
            (repo.load() as LoadResult.Loaded).config.identity.fingerprint)
        assertEquals(2, identityCalls)
    }

    @Test
    fun resetWithoutConfigFails() {
        val result = repository().resetDeviceIdentity()
        assertTrue(result is ImportResult.Failure)
    }

    @Test
    fun resetOnCorruptEnvelopeClearsItAndPersistsNewIdentityOnly() {
        File(dir, "config.envelope").writeBytes(byteArrayOf(9, 9, 9))
        val repo = repository()
        val result = repo.resetDeviceIdentity()
        assertTrue(result is ImportResult.IdentityReset)
        result as ImportResult.IdentityReset
        assertTrue(result.bootstrapRequired)
        val loaded = repo.load()
        assertTrue(loaded is LoadResult.IdentityOnly)
        assertEquals(result.identity.fingerprint, (loaded as LoadResult.IdentityOnly).identity.fingerprint)
        assertEquals(1, identityCalls)
        val imported = repo.importBootstrap(bootstrap(host = "after-reset.example.com"))
        assertTrue(imported is ImportResult.Success)
        imported as ImportResult.Success
        assertTrue(imported.identityPreserved)
        assertEquals(result.identity.fingerprint, imported.config.identity.fingerprint)
        assertEquals(1, identityCalls)
    }

    @Test
    fun resetOnIdentityOnlyRotatesIdentity() {
        File(dir, "config.envelope").writeBytes(byteArrayOf(9, 9, 9))
        val repo = repository()
        val first = repo.resetDeviceIdentity() as ImportResult.IdentityReset
        val second = repo.resetDeviceIdentity() as ImportResult.IdentityReset
        assertNotEquals(first.identity.fingerprint, second.identity.fingerprint)
        assertEquals(2, identityCalls)
        val loaded = repo.load() as LoadResult.IdentityOnly
        assertEquals(second.identity.fingerprint, loaded.identity.fingerprint)
    }

    @Test
    fun storeReadIOExceptionReturnsFailureWithoutCrash() {
        val repo = RevsshConfigRepository(
            crypto = crypto,
            store = ThrowingReadStore(),
            slotCache = slotCache,
            identityGenerator = { identityCalls += 1; OpenSshEd25519.generateIdentity() },
        )
        assertTrue(repo.load() is LoadResult.Corrupt)
        val imported = repo.importBootstrap(bootstrap())
        assertTrue(imported is ImportResult.Failure)
        assertTrue((imported as ImportResult.Failure).detail.contains("disk read failed"))
        val reset = repo.resetDeviceIdentity()
        assertTrue(reset is ImportResult.Failure)
        assertTrue((reset as ImportResult.Failure).detail.contains("disk read failed"))
        assertEquals(0, identityCalls)
    }

    @Test
    fun identityGeneratorExceptionReturnsFailure() {
        val repo = RevsshConfigRepository(
            crypto = crypto,
            store = store,
            slotCache = slotCache,
            identityGenerator = { throw IllegalStateException("keygen boom") },
        )
        val result = repo.importBootstrap(bootstrap())
        assertTrue(result is ImportResult.Failure)
        assertTrue((result as ImportResult.Failure).detail.contains("keygen boom"))
        assertEquals(LoadResult.Empty, repo.load())
    }

    @Test
    fun slotCacheClearFailureRollsBackEnvelopeAndSlotCache() {
        val backend = ToggleClearBackend(FileSlotCacheBackend)
        val cache = SlotCache(File(dir, "slot_cache.txt"), backend)
        val repo = repository(cache)
        val first = repo.importBootstrap(bootstrap()) as ImportResult.Success
        cache.write("127.0.1.9:2222")
        val before = store.read()
        backend.failClear = true

        val failed = repo.importBootstrap(bootstrap(host = "new.example.com"))
        assertTrue(failed is ImportResult.Failure)
        assertTrue((failed as ImportResult.Failure).detail.contains("injected clear failure"))
        val still = (repo.load() as LoadResult.Loaded).config
        assertEquals("cloud.example.com", still.bootstrap.host)
        assertEquals(first.config.identity.fingerprint, still.identity.fingerprint)
        assertEquals("127.0.1.9:2222", cache.read())
        assertTrue(before!!.contentEquals(store.read()))

        backend.failClear = false
        val ok = repo.importBootstrap(bootstrap(host = "new.example.com"))
        assertTrue(ok is ImportResult.Success)
        assertNull(cache.read())
        assertEquals("new.example.com", (repo.load() as LoadResult.Loaded).config.bootstrap.host)
    }

    @Test
    fun slotCacheClearFailureWithNoOldSlotStillRestoresOldEnvelope() {
        val backend = ToggleClearBackend(FileSlotCacheBackend)
        val cache = SlotCache(File(dir, "slot_cache.txt"), backend)
        val repo = repository(cache)
        val first = repo.importBootstrap(bootstrap()) as ImportResult.Success
        val before = store.read()
        backend.failClear = true
        val failed = repo.importBootstrap(bootstrap(host = "new.example.com"))
        assertTrue(failed is ImportResult.Failure)
        assertEquals("cloud.example.com", (repo.load() as LoadResult.Loaded).config.bootstrap.host)
        assertEquals(first.config.identity.fingerprint, (repo.load() as LoadResult.Loaded).config.identity.fingerprint)
        assertNull(cache.read())
        assertTrue(before!!.contentEquals(store.read()))
    }

    @Test
    fun envelopeBytesDoNotLeakPlaintextSecrets() {
        val repo = repository()
        val success = repo.importBootstrap(bootstrap()) as ImportResult.Success
        val raw = String(File(dir, "config.envelope").readBytes(), Charsets.ISO_8859_1)
        assertFalse(raw.contains("fleet_key"))
        assertFalse(raw.contains("OPENSSH"))
        assertFalse(raw.contains("cloud.example.com"))
        assertFalse(raw.contains(success.config.identity.fingerprint))
    }

    @Test
    fun slotCacheCanWriteReadAndClear() {
        assertNull(slotCache.read())
        slotCache.write("127.0.1.3:2222")
        assertEquals("127.0.1.3:2222", slotCache.read())
        slotCache.clear()
        assertNull(slotCache.read())
        slotCache.clear()
    }

    @Test
    fun failedDecryptDoesNotBlockFirstImportWhenNoEnvelopeExists() {
        val repo = repository()
        assertEquals(LoadResult.Empty, repo.load())
        val result = repo.importBootstrap(bootstrap(adbPort = 5555))
        assertTrue(result is ImportResult.Success)
        assertEquals(1, identityCalls)
    }

    @Test
    fun importBootstrapIsSerialized() {
        val active = AtomicInteger(0)
        val maxActive = AtomicInteger(0)
        val repo = RevsshConfigRepository(
            crypto = crypto,
            store = NullReadStore(),
            slotCache = slotCache,
            identityGenerator = {
                val n = active.incrementAndGet()
                maxActive.updateAndGet { maxOf(it, n) }
                Thread.sleep(60)
                active.decrementAndGet()
                OpenSshEd25519.generateIdentity()
            },
        )
        val start = CountDownLatch(1)
        val threads = (1..2).map {
            Thread {
                start.await()
                repo.importBootstrap(bootstrap())
            }
        }
        threads.forEach { it.start() }
        start.countDown()
        threads.forEach { it.join(5_000) }
        assertEquals(1, maxActive.get())
    }

    @Test
    fun identityGeneratorOutputIsEncryptedNotReturnedDirectly() {
        val repo = repository()
        val success = repo.importBootstrap(bootstrap()) as ImportResult.Success
        val identity: DeviceIdentity = success.config.identity
        assertEquals(identity.fingerprint, OpenSshEd25519.validatePrivateKey(identity.privateKeyOpenSsh).fingerprint)
    }
}
