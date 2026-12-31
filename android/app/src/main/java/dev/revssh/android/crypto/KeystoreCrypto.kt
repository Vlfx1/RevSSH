package dev.revssh.android.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.nio.ByteBuffer
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Injectable for JVM tests so AndroidKeyStore is replaced with a plain AES key. */
interface SecretKeyProvider {
    fun getOrCreateKey(): SecretKey
}

class AndroidKeystoreKeyProvider(
    private val alias: String = DEFAULT_ALIAS,
) : SecretKeyProvider {
    override fun getOrCreateKey(): SecretKey = synchronized(KEY_LOCK) {
        val store = KeyStore.getInstance(PROVIDER).apply { load(null, null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(false)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        generator.generateKey()
    }

    companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val DEFAULT_ALIAS = "dev.revssh.android.master.v1"

        // Shared across all provider instances so concurrent first-use
        // generateKey() calls for the same alias cannot overwrite each other.
        private val KEY_LOCK = Any()
    }
}

/**
 * Single-envelope AES-256-GCM crypto: redacted version byte + 12-byte IV +
 * ciphertext/tag. AAD binds a blob to its purpose so ciphertext cannot be
 * moved between fields.
 */
class KeystoreCrypto internal constructor(
    private val keys: SecretKeyProvider = AndroidKeystoreKeyProvider(),
) {
    fun encrypt(plaintext: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, keys.getOrCreateKey())
        cipher.updateAAD(aad)
        val iv = cipher.iv
        require(iv.size == IV_LEN) { "unexpected GCM IV length" }
        val ciphertext = cipher.doFinal(plaintext)
        return ByteBuffer.allocate(1 + IV_LEN + ciphertext.size)
            .put(VERSION)
            .put(iv)
            .put(ciphertext)
            .array()
    }

    fun decrypt(blob: ByteArray, aad: ByteArray): ByteArray {
        require(blob.size >= 1 + IV_LEN + TAG_BITS / 8) { "ciphertext too short" }
        require(blob[0] == VERSION) { "unsupported envelope version" }
        val iv = blob.copyOfRange(1, 1 + IV_LEN)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, keys.getOrCreateKey(), GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(aad)
        return cipher.doFinal(blob, 1 + IV_LEN, blob.size - 1 - IV_LEN)
    }

    companion object {
        const val VERSION: Byte = 1
        const val IV_LEN = 12
        const val TAG_BITS = 128
        const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
