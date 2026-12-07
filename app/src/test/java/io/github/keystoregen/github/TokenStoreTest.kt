package io.github.keystoregen.github

import android.security.keystore.UserNotAuthenticatedException
import java.security.InvalidKeyException
import java.security.KeyStoreException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class TokenStoreTest {
    private class MemStorage : TokenBlobStorage {
        var value: String? = null
        override fun get() = value
        override fun put(value: String) { this.value = value }
        override fun remove() { value = null }
    }

    /** Fake cipher: "encrypts" by reversing; a broken key throws until resetKey(). */
    private class FakeCipher(var broken: Boolean = false, var failure: Exception? = null, var outdated: Boolean = false) : TokenCipher {
        var resets = 0
        override fun isKeyOutdated() = outdated
        override fun encrypt(plain: ByteArray): ByteArray {
            failure?.let { throw it }
            if (broken) throw InvalidKeyException("invalidated")
            return plain.reversedArray()
        }
        override fun decrypt(data: ByteArray): ByteArray {
            failure?.let { throw it }
            if (broken) throw InvalidKeyException("invalidated")
            return data.reversedArray()
        }
        override fun resetKey() { resets++; broken = false; outdated = false }
    }

    @Test fun roundTrip() {
        val store = TokenStore(MemStorage(), FakeCipher())
        store.save("ghp_abc")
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
        store.save("new") // key still broken -> reset and retry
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
        }
        val storage = MemStorage().apply { value = "x" }
        TokenStore(storage, cipher).save("t")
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

    @Test fun lockedDeviceKeepsTokenOnSave() {
        val cipher = FakeCipher()
        val (store, storage) = savedStore(cipher)
        val before = storage.value
        cipher.failure = InvalidKeyException("locked", UserNotAuthenticatedException())
        store.save("new")
        assertEquals(before, storage.value)
        assertEquals(0, cipher.resets)
    }

    @Test fun transientKeystoreErrorKeepsTokenAndKey() {
        val cipher = FakeCipher()
        val (store, storage) = savedStore(cipher)
        cipher.failure = KeyStoreException("busy")
        assertNull(store.load())
        assertNotNull(storage.value)
        store.save("new")
        assertEquals(0, cipher.resets)
        cipher.failure = null
        assertEquals("tok", store.load())
    }

    @Test fun tamperedDataIsDropped() {
        val cipher = FakeCipher()
        val (store, storage) = savedStore(cipher)
        cipher.failure = javax.crypto.AEADBadTagException()
        assertNull(store.load())
        assertNull(storage.value)
    }

    @Test fun outdatedKeyIsMigratedWithoutLosingToken() {
        val cipher = FakeCipher()
        val (store, storage) = savedStore(cipher)
        cipher.outdated = true
        assertEquals("tok", store.load())
        assertEquals(1, cipher.resets)
        assertEquals("tok", store.load())
        assertNotNull(storage.value)
    }
}
