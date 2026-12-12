package io.github.keystoregen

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
}
