package io.github.keystoregen.github

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class TokenStoreInstrumentedTest {
    @Test fun keySpecRequiresUnlockedDevice() {
        assertTrue(tokenKeySpec().isUnlockedDeviceRequired)
    }

    // Uses the app's real token prefs and key: don't run on a device with a sign-in you want to keep.
    @Test fun realKeystoreRoundTripAndResetKey() {
        val context = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext
        val store = TokenStore(context)
        try {
            store.save("ghp_test")
            assertEquals("ghp_test", store.load())

            val cipher = KeystoreTokenCipher()
            val sealed = cipher.encrypt("ghp_test".toByteArray())
            cipher.resetKey()
            assertTrue(runCatching { cipher.decrypt(sealed) }.isFailure)
            assertNull(store.load())
            store.save("ghp_new")
            assertEquals("ghp_new", store.load())
        } finally {
            store.clear()
        }
    }
}
