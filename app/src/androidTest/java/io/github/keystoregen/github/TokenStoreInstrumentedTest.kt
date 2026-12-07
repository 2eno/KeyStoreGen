package io.github.keystoregen.github

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class TokenStoreInstrumentedTest {
    @Test fun keySpecRequiresUnlockedDevice() {
        assertTrue(tokenKeySpec().isUnlockedDeviceRequired)
    }

    @Test fun realKeystoreRoundTripAndResetKey() {
        val context = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext
        val store = TokenStore(context)
        store.save("ghp_test")
        assertEquals("ghp_test", store.load())
        store.clear()
    }
}
