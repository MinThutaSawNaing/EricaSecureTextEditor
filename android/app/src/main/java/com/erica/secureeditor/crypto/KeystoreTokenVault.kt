package com.erica.secureeditor.crypto

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore-backed secret vault replacing Windows DPAPI.
 *
 * Caches the Keystore `SecretKey` handle and unwrapped recovery key in memory to avoid
 * repeated Binder IPC to `AndroidKeyStore` during periodic background recovery snapshots.
 * Check values are never persisted, matching the Windows security model.
 */
class KeystoreTokenVault(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val lock = Any()

    @Volatile
    private var cachedKeystoreKey: SecretKey? = null

    private var cachedRecoveryKeyBytes: ByteArray? = null

    fun hasOrganizationTokens(): Boolean =
        prefs.contains(KEY_ORG_TOKENS_PROTECTED)

    fun saveOrganizationTokens(tokens: OrganizationTokenPair) {
        val payload = (ORG_TOKEN_PREFIX + tokens.token1 + tokens.token2)
            .toByteArray(StandardCharsets.US_ASCII)
        try {
            val protectedBlob = protectBytes(payload)
            prefs.edit().putString(KEY_ORG_TOKENS_PROTECTED, protectedBlob).apply()
        } finally {
            payload.fill(0)
        }
    }

    fun loadOrganizationTokens(): OrganizationTokenPair? {
        val encoded = prefs.getString(KEY_ORG_TOKENS_PROTECTED, null) ?: return null
        val decrypted = runCatching { unprotectBytes(encoded) }.getOrNull() ?: return null
        return try {
            val text = String(decrypted, StandardCharsets.US_ASCII)
            if (!text.startsWith(ORG_TOKEN_PREFIX) || text.length != ORG_TOKEN_PREFIX.length + 32) {
                null
            } else {
                val body = text.substring(ORG_TOKEN_PREFIX.length)
                OrganizationTokenPair(body.substring(0, 16), body.substring(16, 32))
            }
        } finally {
            decrypted.fill(0)
        }
    }

    fun clearOrganizationTokens() {
        prefs.edit().remove(KEY_ORG_TOKENS_PROTECTED).apply()
    }

    /**
     * Returns a fresh copy of the 64-byte ASCII hex recovery key for Rust native calls.
     * Caller should zeroize the returned array after use.
     */
    fun getOrCreateRecoveryKeyBytes(): ByteArray = synchronized(lock) {
        cachedRecoveryKeyBytes?.let { return it.copyOf() }

        val existing = prefs.getString(KEY_RECOVERY_PROTECTED, null)
        if (existing != null) {
            val decrypted = runCatching { unprotectBytes(existing) }.getOrNull()
            if (decrypted != null && decrypted.isNotEmpty()) {
                cachedRecoveryKeyBytes = decrypted
                return decrypted.copyOf()
            }
        }

        val random = ByteArray(32)
        SecureRandom().nextBytes(random)
        val hexBytes = ByteArray(64)
        for (i in 0 until 32) {
            val v = random[i].toInt() and 0xFF
            hexBytes[i * 2] = HEX_CHARS[v ushr 4]
            hexBytes[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        random.fill(0)
        prefs.edit().putString(KEY_RECOVERY_PROTECTED, protectBytes(hexBytes)).apply()
        cachedRecoveryKeyBytes = hexBytes
        hexBytes.copyOf()
    }

    fun wipeMemoryCaches() = synchronized(lock) {
        cachedRecoveryKeyBytes?.fill(0)
        cachedRecoveryKeyBytes = null
    }

    private fun getOrCreateKeystoreKey(): SecretKey {
        cachedKeystoreKey?.let { return it }
        synchronized(lock) {
            cachedKeystoreKey?.let { return it }
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val existing = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
            val resolved = existing ?: run {
                val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
                val spec = KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build()
                keyGenerator.init(spec)
                keyGenerator.generateKey()
            }
            cachedKeystoreKey = resolved
            return resolved
        }
    }

    private fun protectBytes(plain: ByteArray): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKeystoreKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plain)
        val combined = ByteArray(1 + iv.size + ciphertext.size)
        combined[0] = iv.size.toByte()
        System.arraycopy(iv, 0, combined, 1, iv.size)
        System.arraycopy(ciphertext, 0, combined, 1 + iv.size, ciphertext.size)
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    private fun unprotectBytes(encoded: String): ByteArray {
        val combined = Base64.decode(encoded, Base64.NO_WRAP)
        require(combined.size > 13) { "Corrupted Keystore blob." }
        val ivLen = combined[0].toInt() and 0xFF
        require(ivLen in 12..16 && combined.size > 1 + ivLen + 16) { "Invalid Keystore IV." }
        val iv = combined.copyOfRange(1, 1 + ivLen)
        val ciphertext = combined.copyOfRange(1 + ivLen, combined.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKeystoreKey(), GCMParameterSpec(128, iv))
        return cipher.doFinal(ciphertext)
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "erica_secure_text_editor_vault_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val PREFS_NAME = "erica_secure_vault"
        private const val KEY_ORG_TOKENS_PROTECTED = "org_tokens_protected"
        private const val KEY_RECOVERY_PROTECTED = "recovery_key_protected"
        private const val ORG_TOKEN_PREFIX = "ERICAORG-TOKENS\u0001"
        private val HEX_CHARS = "0123456789abcdef".toByteArray(StandardCharsets.US_ASCII)
    }
}
