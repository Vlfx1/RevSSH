package dev.revssh.android.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class KeystoreEnvelopeTest {
    private class CountingKeyProvider : SecretKeyProvider {
        val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        var calls = 0
        override fun getOrCreateKey(): SecretKey {
            calls += 1
            return key
        }
    }

    private val provider = CountingKeyProvider()
    private val crypto = KeystoreCrypto(provider)
    private val aad = "test-aad".toByteArray()

    @Test
    fun encryptDecryptRoundTrip() {
        val plain = "hello revssh".toByteArray()
        val blob = crypto.encrypt(plain, aad)
        assertArrayEquals(plain, crypto.decrypt(blob, aad))
    }

    @Test
    fun emptyPlaintextRoundTrip() {
        val blob = crypto.encrypt(ByteArray(0), aad)
        assertArrayEquals(ByteArray(0), crypto.decrypt(blob, aad))
    }

    @Test
    fun encryptionUsesRandomIv() {
        val plain = ByteArray(32) { it.toByte() }
        val first = crypto.encrypt(plain, aad)
        val second = crypto.encrypt(plain, aad)
        assertFalse(first.contentEquals(second))
        assertArrayEquals(plain, crypto.decrypt(first, aad))
        assertArrayEquals(plain, crypto.decrypt(second, aad))
    }

    @Test
    fun decryptFailsWithWrongAad() {
        val blob = crypto.encrypt("secret".toByteArray(), aad)
        val failed = runCatching { crypto.decrypt(blob, "other-aad".toByteArray()) }.isFailure
        assertTrue(failed)
    }

    @Test
    fun decryptFailsOnTamperedCiphertext() {
        val blob = crypto.encrypt("secret".toByteArray(), aad)
        val tampered = blob.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0x01).toByte()
        assertTrue(runCatching { crypto.decrypt(tampered, aad) }.isFailure)
    }

    @Test
    fun decryptRejectsUnknownVersion() {
        val blob = crypto.encrypt("secret".toByteArray(), aad)
        blob[0] = 2
        assertTrue(runCatching { crypto.decrypt(blob, aad) }.isFailure)
    }

    @Test
    fun decryptRejectsTruncatedEnvelope() {
        assertTrue(runCatching { crypto.decrypt(ByteArray(4), aad) }.isFailure)
        val blob = crypto.encrypt("secret".toByteArray(), aad)
        assertTrue(runCatching { crypto.decrypt(blob.copyOf(10), aad) }.isFailure)
    }

    @Test
    fun keyProviderIsConsultedOncePerOperation() {
        val before = provider.calls
        val blob = crypto.encrypt("x".toByteArray(), aad)
        assertEquals(before + 1, provider.calls)
        crypto.decrypt(blob, aad)
        assertEquals(before + 2, provider.calls)
    }

    @Test
    fun keystoreProviderDefaultsAreStable() {
        assertEquals("AndroidKeyStore", AndroidKeystoreKeyProvider.PROVIDER)
        assertEquals("dev.revssh.android.master.v1", AndroidKeystoreKeyProvider.DEFAULT_ALIAS)
        assertEquals(12, KeystoreCrypto.IV_LEN)
        assertEquals(128, KeystoreCrypto.TAG_BITS)
    }
}
