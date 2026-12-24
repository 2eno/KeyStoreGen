package io.github.keystoregen.github

import android.security.keystore.UserNotAuthenticatedException
import java.security.InvalidKeyException
import java.security.KeyStoreException
import java.security.UnrecoverableKeyException
import java.util.Base64
import javax.crypto.AEADBadTagException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class TokenStoreTest {
    private class MemStorage : TokenBlobStorage {
        var value: String? = null
        override fun get() = value
        var failPut = false
        override fun put(value: String): Boolean {
            if (failPut) return false
            this.value = value
            return true
        }
        override fun remove() { value = null }
    }

    /**
     * Fake cipher: a blob is the key id followed by the reversed bytes, so deleting a key really makes
     * its blobs unreadable. Id 0 is the legacy key. A broken key throws until resetKey().
     */
    private class FakeCipher(var broken: Boolean = false, var failure: Exception? = null) : TokenCipher {
        var encryptFailure: Exception? = null
        var legacyKey = false
        var currentKey: Byte? = null
        var resets = 0
        private var generation: Byte = 0

        override fun isKeyOutdated() = legacyKey
        override fun encrypt(plain: ByteArray): ByteArray {
            (encryptFailure ?: failure)?.let { throw it }
            if (broken) throw InvalidKeyException("invalidated")
            val id = currentKey ?: (++generation).also { currentKey = it }
            return byteArrayOf(id) + plain.reversedArray()
        }
        override fun decrypt(data: ByteArray): ByteArray {
            failure?.let { throw it }
            if (broken) throw InvalidKeyException("invalidated")
            val known = if (data[0] == LEGACY) legacyKey else data[0] == currentKey
            if (!known) throw AEADBadTagException()
            return data.copyOfRange(1, data.size).reversedArray()
        }
        override fun resetKey() { resets++; broken = false; legacyKey = false; currentKey = null }
        override fun deleteLegacyKey() { legacyKey = false }
    }

    /** A token as an older app version left it: encrypted with the legacy key. */
    private fun legacyStore(): Triple<TokenStore, MemStorage, FakeCipher> {
        val cipher = FakeCipher().apply { legacyKey = true }
        val blob = byteArrayOf(LEGACY) + "tok".toByteArray().reversedArray()
        val storage = MemStorage().apply { value = Base64.getEncoder().encodeToString(blob) }
        return Triple(TokenStore(storage, cipher), storage, cipher)
    }

    @Test fun roundTrip() {
        val store = TokenStore(MemStorage(), FakeCipher())
        assertTrue(store.save("ghp_abc"))
        assertEquals("ghp_abc", store.load())
    }

    @Test fun missingTokenLoadsNull() {
        assertNull(TokenStore(MemStorage(), FakeCipher()).load())
    }

    @Test fun invalidKeyMakesLoadNullAndSaveWorksAgain() {
        val storage = MemStorage()
        val cipher = FakeCipher()
        val store = TokenStore(storage, cipher)
        store.save("old")
        cipher.broken = true
        assertNull(store.load())
        assertNull(storage.value)
        assertTrue(store.save("new")) // key still broken -> reset and retry
        assertEquals(1, cipher.resets)
        assertEquals("new", store.load())
    }

    @Test fun corruptStoredDataLoadsNull() {
        val storage = MemStorage().apply { value = "!!not base64!!" }
        assertNull(TokenStore(storage, FakeCipher()).load())
        assertNull(storage.value)
    }

    @Test fun saveNeverThrowsWhenKeyCannotBeRecreated() {
        val cipher = object : TokenCipher {
            override fun encrypt(plain: ByteArray): ByteArray = throw InvalidKeyException()
            override fun decrypt(data: ByteArray): ByteArray = throw InvalidKeyException()
            override fun resetKey() {}
            override fun isKeyOutdated() = false
            override fun deleteLegacyKey() {}
        }
        val storage = MemStorage().apply { value = "x" }
        assertFalse(TokenStore(storage, cipher).save("t"))
        assertNull(storage.value)
    }

    private fun savedStore(cipher: FakeCipher): Pair<TokenStore, MemStorage> {
        val storage = MemStorage()
        TokenStore(storage, cipher).save("tok")
        return TokenStore(storage, cipher) to storage
    }

    @Test fun lockedDeviceKeepsTokenOnLoad() {
        // Android may report a locked device wrapped as the cause of another exception.
        val locked = listOf(
            UserNotAuthenticatedException(),
            InvalidKeyException("locked", UserNotAuthenticatedException()),
            KeyStoreException("locked", UserNotAuthenticatedException()),
            // Android 12+: no UserNotAuthenticatedException, only android.security.KeyStoreException
            // (its constructor is hidden, hence plain Exceptions with its messages here).
            InvalidKeyException("Keystore operation failed", Exception("Device locked")),
            InvalidKeyException(
                "Keystore operation failed",
                Exception("Device locked (internal Keystore code: -72 message: device is locked.)"),
            ),
            UnrecoverableKeyException("Failed to obtain information about key")
                .apply { initCause(Exception("User authentication required")) },
        )
        for (e in locked) {
            val cipher = FakeCipher()
            val (store, storage) = savedStore(cipher)
            cipher.failure = e
            assertNull(store.load())
            assertNotNull("blob must survive: $e", storage.value)
            cipher.failure = null
            assertEquals("tok", store.load())
        }
    }

    @Test fun lockedDeviceOnSaveDropsOldTokenButKeepsKey() {
        val locked = listOf(
            InvalidKeyException("locked", UserNotAuthenticatedException()),
            InvalidKeyException("Keystore operation failed", Exception("Device locked")),
        )
        for (e in locked) {
            val cipher = FakeCipher()
            val (store, storage) = savedStore(cipher)
            cipher.failure = e
            assertFalse(store.save("new"))
            assertNull(storage.value)
            assertEquals("key must survive: $e", 0, cipher.resets)
        }
    }

    // Any other cause still counts as a broken key, so save() can replace it.
    @Test fun invalidKeyWithOtherKeystoreCauseIsPermanent() {
        assertTrue(InvalidKeyException("Keystore operation failed", Exception("Invalid key blob")).isPermanent())
    }

    @Test fun failedWriteOnSaveIsReportedAndDropsOldToken() {
        val (store, storage) = savedStore(FakeCipher())
        storage.failPut = true
        assertFalse(store.save("new"))
        assertNull(store.load())
    }

    @Test fun transientKeystoreErrorKeepsTokenOnLoadButNotOnSave() {
        val cipher = FakeCipher()
        val (store, storage) = savedStore(cipher)
        cipher.failure = KeyStoreException("busy")
        assertNull(store.load())
        assertNotNull(storage.value)
        assertFalse(store.save("new"))
        assertEquals(0, cipher.resets)
        cipher.failure = null
        assertNull("the replaced token must not come back", store.load())
        assertTrue(store.save("new"))
        assertEquals("new", store.load())
    }

    @Test fun tamperedDataIsDropped() {
        val cipher = FakeCipher()
        val (store, storage) = savedStore(cipher)
        cipher.failure = AEADBadTagException()
        assertNull(store.load())
        assertNull(storage.value)
    }

    @Test fun outdatedKeyIsMigratedWithoutLosingToken() {
        val (store, storage, cipher) = legacyStore()
        val before = storage.value
        assertEquals("tok", store.load())
        assertFalse(cipher.legacyKey)
        assertNotEquals(before, storage.value)
        assertEquals("tok", store.load())
    }

    @Test fun failedEncryptDuringMigrationKeepsBlobReadable() {
        val failures = listOf(
            UserNotAuthenticatedException(), // device locked in between
            KeyStoreException("busy"),
            InvalidKeyException("new key unusable"),
        )
        for (e in failures) {
            val (store, storage, cipher) = legacyStore()
            val before = storage.value
            cipher.encryptFailure = e
            assertEquals("tok", store.load())
            assertEquals("blob must survive: $e", before, storage.value)
            assertTrue("legacy key must survive: $e", cipher.legacyKey)
            assertEquals("tok", store.load())
            cipher.encryptFailure = null
            assertEquals("tok", store.load()) // migration is retried
            assertFalse(cipher.legacyKey)
        }
    }

    @Test fun failedWriteDuringMigrationKeepsLegacyKey() {
        val (store, storage, cipher) = legacyStore()
        storage.failPut = true
        assertEquals("tok", store.load())
        assertTrue(cipher.legacyKey)
        assertEquals("tok", store.load())
    }

    // Accepted trade-off: an InvalidKeyException without a locked-device cause counts as permanent.
    // If a device reports a temporary state that way, the token is dropped and the user signs in again.
    @Test fun bareInvalidKeyExceptionDropsToken() {
        val cipher = FakeCipher()
        val (store, storage) = savedStore(cipher)
        cipher.failure = InvalidKeyException("maybe temporary")
        assertNull(store.load())
        assertNull(storage.value)
    }

    @Test fun missingKeyMakesLoadNullAndSaveWorksAgain() {
        val cipher = FakeCipher()
        val (store, storage) = savedStore(cipher)
        cipher.currentKey = null
        assertNull(store.load())
        assertNull(storage.value)
        store.save("new")
        assertEquals("new", store.load())
    }

    @Test fun secondKeyIsTriedWhenFirstDoesNotMatch() {
        val result = firstSuccessful(listOf({ throw AEADBadTagException() }, { "ok" }))
        assertEquals("ok", result)
    }

    @Test fun temporaryErrorWinsOverPermanentOneAcrossKeys() {
        val busy = KeyStoreException("busy")
        val attempts = listOf<() -> String>({ throw busy }, { throw AEADBadTagException() })
        for (order in listOf(attempts, attempts.reversed())) {
            assertSame(busy, runCatching { firstSuccessful(order) }.exceptionOrNull())
        }
    }

    @Test fun noKeyAtAllIsPermanent() {
        val e = runCatching { firstSuccessful(emptyList<() -> String>()) }.exceptionOrNull()
        assertTrue(e!!.isPermanent())
    }

    private companion object {
        const val LEGACY: Byte = 0
    }
}
