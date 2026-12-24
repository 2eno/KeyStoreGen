package io.github.keystoregen.github

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import androidx.core.content.edit
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Where the GitHub token lives between app starts. */
interface TokenStorage {
    fun load(): String?
    /** Returns false if the token could not be stored, so it is gone after a restart. */
    fun save(token: String): Boolean
    fun clear()
}

/** Encrypts and decrypts the token bytes; split out so the error paths can be tested off-device. */
interface TokenCipher {
    fun encrypt(plain: ByteArray): ByteArray
    fun decrypt(data: ByteArray): ByteArray

    /** Deletes all keys so the next [encrypt] creates a fresh one. */
    fun resetKey()

    /** Deletes only the key of older app versions; the current one stays. */
    fun deleteLegacyKey()

    /** True if the existing key lacks the current hardening (keys made by older app versions). */
    fun isKeyOutdated(): Boolean
}

/** Where the encrypted token is kept. */
interface TokenBlobStorage {
    fun get(): String?
    /** Returns true once the value is durably written. */
    fun put(value: String): Boolean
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
        val token = try {
            String(cipher.decrypt(Base64.getDecoder().decode(data)))
        } catch (e: Exception) {
            // Only drop the blob when it can never be read again. Locked device and unknown
            // (possibly transient) keystore errors keep it, so a later start can still succeed.
            if (e.isPermanent()) storage.remove()
            return null
        }
        // Keys from older app versions lack setUnlockedDeviceRequired: re-encrypt under a new key.
        if (runCatching { cipher.isKeyOutdated() }.getOrDefault(false)) migrate(token)
        return token
    }

    // The old key is deleted only after the new blob is on disk. On any failure the old blob and key
    // stay, and the next load() tries again.
    private fun migrate(token: String) {
        runCatching {
            if (storage.put(encode(cipher.encrypt(token.toByteArray())))) cipher.deleteLegacyKey()
        }
    }

    /**
     * Returns false if the token could not be stored, so it is gone after a restart. The previous
     * token is removed even then: it has been replaced and must not come back on a later [load].
     */
    override fun save(token: String): Boolean {
        val sealed = seal(token.toByteArray())
        if (sealed != null && storage.put(encode(sealed))) return true
        storage.remove()
        return false
    }

    private fun seal(plain: ByteArray): ByteArray? = try {
        cipher.encrypt(plain)
    } catch (e: Exception) {
        if (e.isPermanent()) {
            // Permanently broken key: delete it, make a new one and retry once.
            cipher.resetKey()
            runCatching { cipher.encrypt(plain) }.getOrNull()
        } else {
            // Locked device or unknown/transient error: the key is still good, keep it.
            null
        }
    }

    override fun clear() = storage.remove()

    private fun encode(data: ByteArray) = Base64.getEncoder().encodeToString(data)
}

/**
 * True only for errors that will never go away: key invalidated/unrecoverable, tampered or
 * malformed data. A locked device is temporary and wins over everything else in the chain.
 *
 * Trade-off: any other InvalidKeyException counts as permanent. A device that reports a temporary
 * state this way costs the user one new sign-in; keeping an unusable blob would be worse.
 */
internal fun Throwable.isPermanent(): Boolean {
    val chain = generateSequence(this) { it.cause }.take(8).toList()
    if (chain.any { it.isDeviceLocked() }) return false
    return chain.any {
        it is KeyPermanentlyInvalidatedException || it is UnrecoverableKeyException ||
            it is AEADBadTagException || it is IllegalArgumentException ||
            // InvalidKeyException is how the Keystore reports an unusable key
            it is InvalidKeyException
    }
}

/**
 * Since Android 12, Keystore reports a locked device as KM_ERROR_DEVICE_LOCKED, which the framework
 * doesn't map to UserNotAuthenticatedException but wraps as an InvalidKeyException caused by
 * android.security.KeyStoreException. getKey() wraps ResponseCode.LOCKED in an
 * UnrecoverableKeyException the same way. That class is only public from API 33, so match its
 * message; AOSP uses these fixed English texts from Android 10 on (13+ appends details).
 */
private fun Throwable.isDeviceLocked() = this is UserNotAuthenticatedException ||
    LOCKED_MESSAGES.any { message.orEmpty().startsWith(it) }

private val LOCKED_MESSAGES = listOf("Device locked", "User authentication required")

/**
 * Returns the first attempt that works, one attempt per existing key. If all fail, a temporary error
 * is preferred over a permanent one, so the token isn't dropped while one key might still read it.
 */
internal fun <T> firstSuccessful(attempts: List<() -> T>): T {
    val errors = attempts.map { attempt ->
        try {
            return attempt()
        } catch (e: Exception) {
            e
        }
    }
    throw errors.firstOrNull { !it.isPermanent() } ?: errors.lastOrNull()
        ?: UnrecoverableKeyException("no token key")
}

private class PrefsTokenBlobStorage(private val prefs: SharedPreferences) : TokenBlobStorage {
    override fun get() = prefs.getString(TOKEN, null)
    // commit(), not apply(): the legacy key is deleted right after this write.
    override fun put(value: String) = prefs.edit().putString(TOKEN, value).commit()
    override fun remove() = prefs.edit { remove(TOKEN) }
}

internal class KeystoreTokenCipher : TokenCipher {
    override fun encrypt(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        return cipher.iv + cipher.doFinal(plain)
    }

    // The blob doesn't say which key sealed it; both can exist until migration has finished.
    override fun decrypt(data: ByteArray): ByteArray {
        val keyStore = keyStore()
        return firstSuccessful(
            listOf(ALIAS, LEGACY_ALIAS).filter { keyStore.containsAlias(it) }.map { alias ->
                {
                    val cipher = Cipher.getInstance(TRANSFORMATION)
                    cipher.init(Cipher.DECRYPT_MODE, keyStore.getKey(alias, null), GCMParameterSpec(128, data, 0, IV_BYTES))
                    cipher.doFinal(data, IV_BYTES, data.size - IV_BYTES)
                }
            },
        )
    }

    override fun resetKey() {
        runCatching { keyStore().run { deleteEntry(ALIAS); deleteEntry(LEGACY_ALIAS) } }
    }

    override fun deleteLegacyKey() {
        runCatching { keyStore().deleteEntry(LEGACY_ALIAS) }
    }

    // KeyInfo can't tell whether an existing key has setUnlockedDeviceRequired, so keys from
    // older versions live under LEGACY_ALIAS and are replaced by ALIAS keys on the next load().
    override fun isKeyOutdated() = keyStore().containsAlias(LEGACY_ALIAS)

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun key(): SecretKey {
        (keyStore().getKey(ALIAS, null) as SecretKey?)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(tokenKeySpec())
            generateKey()
        }
    }
}

/** Key parameters, separate so an instrumented test can check them. */
internal fun tokenKeySpec(): KeyGenParameterSpec =
    KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setUnlockedDeviceRequired(true)
        .build()

private const val LEGACY_ALIAS = "github-token"
private const val ALIAS = "github-token-v2"
private const val TOKEN = "token"
private const val TRANSFORMATION = "AES/GCM/NoPadding"
private const val IV_BYTES = 12
