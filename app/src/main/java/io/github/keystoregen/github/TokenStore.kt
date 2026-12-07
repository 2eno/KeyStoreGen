package io.github.keystoregen.github

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.core.content.edit
import android.security.keystore.UserNotAuthenticatedException
import java.security.InvalidKeyException
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Where the GitHub token lives between app starts. */
interface TokenStorage {
    fun load(): String?
    fun save(token: String)
    fun clear()
}

/** Encrypts and decrypts the token bytes; split out so the error paths can be tested off-device. */
interface TokenCipher {
    fun encrypt(plain: ByteArray): ByteArray
    fun decrypt(data: ByteArray): ByteArray

    /** Deletes the key so the next [encrypt] creates a fresh one. */
    fun resetKey()
}

/** Where the encrypted token is kept. */
interface TokenBlobStorage {
    fun get(): String?
    fun put(value: String)
    fun remove()
}

/**
 * Keeps the GitHub token across app starts, encrypted with an AES key that lives in the
 * Android Keystore and can't be exported. Backups are off for the whole app.
 *
 * If the key is gone or invalid (new screen lock, biometrics changed, restored data), the stored
 * token is dropped and the user has to sign in again; the app never crashes because of it.
 */
class TokenStore(private val storage: TokenBlobStorage, private val cipher: TokenCipher) : TokenStorage {
    constructor(context: Context) : this(
        PrefsTokenBlobStorage(context.getSharedPreferences("github", Context.MODE_PRIVATE)),
        KeystoreTokenCipher(),
    )

    override fun load(): String? {
        val data = storage.get() ?: return null
        return try {
            String(cipher.decrypt(Base64.getDecoder().decode(data)))
        } catch (e: Exception) {
            // A locked device is temporary: keep the token. Anything else means it is unreadable.
            if (!e.isDeviceLocked()) storage.remove()
            null
        }
    }

    override fun save(token: String) {
        val plain = token.toByteArray()
        val sealed = try {
            cipher.encrypt(plain)
        } catch (e: Exception) {
            if (e.isDeviceLocked()) return
            // Broken key: delete it, make a new one and try once more; otherwise drop the token.
            storage.remove()
            if (e !is InvalidKeyException && e !is java.security.GeneralSecurityException) return
            cipher.resetKey()
            try {
                cipher.encrypt(plain)
            } catch (_: Exception) {
                return
            }
        }
        storage.put(Base64.getEncoder().encodeToString(sealed))
    }

    override fun clear() = storage.remove()

    private fun Exception.isDeviceLocked() = this is UserNotAuthenticatedException
}

private class PrefsTokenBlobStorage(private val prefs: SharedPreferences) : TokenBlobStorage {
    override fun get() = prefs.getString(TOKEN, null)
    override fun put(value: String) = prefs.edit { putString(TOKEN, value) }
    override fun remove() = prefs.edit { remove(TOKEN) }
}

private class KeystoreTokenCipher : TokenCipher {
    override fun encrypt(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        return cipher.iv + cipher.doFinal(plain)
    }

    override fun decrypt(data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, data, 0, IV_BYTES))
        return cipher.doFinal(data, IV_BYTES, data.size - IV_BYTES)
    }

    override fun resetKey() {
        runCatching { keyStore().deleteEntry(ALIAS) }
    }

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun key(): SecretKey {
        (keyStore().getKey(ALIAS, null) as SecretKey?)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setUnlockedDeviceRequired(true)
                    .build(),
            )
            generateKey()
        }
    }
}

private const val ALIAS = "github-token"
private const val TOKEN = "token"
private const val TRANSFORMATION = "AES/GCM/NoPadding"
private const val IV_BYTES = 12
