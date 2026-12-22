package io.github.keystoregen

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ClipboardClearTest {
    @Test
    fun clearsWhenClipStillHoldsOurValue() = assertTrue(shouldClearClipboard("secret", "secret"))

    @Test
    fun keepsClipTheUserReplaced() = assertFalse(shouldClearClipboard("secret", "something else"))

    @Test
    fun keepsClipReplacedByEmptyText() = assertFalse(shouldClearClipboard("secret", ""))

    @Test
    fun clearsWhenClipboardIsUnreadable() = assertTrue(shouldClearClipboard("secret", null))

    @Test
    fun pendingClearStoresOnlyAFingerprint() {
        val p = pendingClipboardClear("secret", nowMs = 1_000L)
        assertFalse(p.fingerprint.contains("secret"))
        assertEquals(1_000L + CLIPBOARD_CLEAR_DELAY_MS, p.dueAtMs)
    }

    @Test
    fun pendingClearIsDueOnlyAfterDelay() {
        val p = pendingClipboardClear("secret", nowMs = 1_000L)
        assertFalse(p.isDue(1_000L + CLIPBOARD_CLEAR_DELAY_MS - 1))
        assertTrue(p.isDue(1_000L + CLIPBOARD_CLEAR_DELAY_MS))
    }

    @Test
    fun pendingClearAfterProcessDeathClearsOurClip() =
        assertTrue(pendingClipboardClear("secret", 0L).shouldClear("secret"))

    @Test
    fun pendingClearAfterProcessDeathKeepsReplacedClip() {
        val p = pendingClipboardClear("secret", 0L)
        assertFalse(p.shouldClear("other"))
        assertFalse(p.shouldClear(""))
    }

    @Test
    fun pendingClearClearsUnreadableClipboard() = assertTrue(pendingClipboardClear("secret", 0L).shouldClear(null))
}
