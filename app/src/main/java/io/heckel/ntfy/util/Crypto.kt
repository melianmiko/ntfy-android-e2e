package io.heckel.ntfy.util

import android.util.Base64
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Symmetric end-to-end encryption of notification messages using AES-256-GCM.
 *
 * The key entered in the settings is an arbitrary passphrase; the actual 256-bit AES key
 * is derived from it via SHA-256. The wire format is standard Base64 of:
 *
 *     nonce (12 bytes) || ciphertext || GCM auth tag (16 bytes)
 *
 * The GCM auth tag makes decryption failures detectable: if a message was not encrypted
 * with the same key (or is not encrypted at all), [decryptOrNull] returns null and the
 * message is displayed as-is with an "not encrypted" indicator.
 */
object Crypto {
    private const val NONCE_BYTES = 12
    private const val TAG_BITS = 128

    /** Encrypts a message, returning a Base64 payload (see class comment for the format). */
    fun encrypt(message: String, key: String): String {
        val nonce = ByteArray(NONCE_BYTES).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, deriveKey(key), GCMParameterSpec(TAG_BITS, nonce))
        val ciphertext = cipher.doFinal(message.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(nonce + ciphertext, Base64.NO_WRAP)
    }

    /**
     * Attempts to Base64-decode and decrypt a message payload.
     * Returns the plaintext, or null if the payload is not valid Base64, too short,
     * or fails GCM authentication (wrong key / not encrypted).
     */
    fun decryptOrNull(payload: String, key: String): String? {
        return try {
            val bytes = Base64.decode(payload.trim(), Base64.DEFAULT)
            if (bytes.size <= NONCE_BYTES) {
                return null
            }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, deriveKey(key), GCMParameterSpec(TAG_BITS, bytes, 0, NONCE_BYTES))
            String(cipher.doFinal(bytes, NONCE_BYTES, bytes.size - NONCE_BYTES), Charsets.UTF_8)
        } catch (_: Exception) {
            null // Invalid Base64, wrong key, tampered payload, ...
        }
    }

    private fun deriveKey(key: String): SecretKeySpec {
        val digest = MessageDigest.getInstance("SHA-256").digest(key.toByteArray(Charsets.UTF_8))
        return SecretKeySpec(digest, "AES")
    }
}
