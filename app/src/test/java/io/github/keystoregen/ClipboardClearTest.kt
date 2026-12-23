package io.github.keystoregen

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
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

    /** Stands in for the device: what survives process death is [stored], [alarmAt] and [clip]. */
    private class FakeDevice : ClipboardClearEnv {
        override var stored: PendingClipboardClear? = null
        var nowMs = 1_000L
        var alarmAt: Long? = null
        var timerDelayMs: Long? = null
        var clip: String? = null
        var readable = true
        var clears = 0
        override fun now() = nowMs
        override fun setAlarm(dueAtMs: Long) { alarmAt = dueAtMs }
        override fun cancelAlarm() { alarmAt = null }
        override fun startTimer(delayMs: Long) { timerDelayMs = delayMs }
        override fun cancelTimer() { timerDelayMs = null }
        override fun readClipboard() = clip.takeIf { readable }
        override fun clearClipboard() { clip = null; clears++ }

        fun copy(value: String, sensitive: Boolean = true) {
            clip = value
            ClipboardClearer(this).onCopied(value, sensitive)
        }

        fun killProcess() { timerDelayMs = null }

        fun assertNothingPending() {
            assertNull(stored)
            assertNull(alarmAt)
            assertNull(timerDelayMs)
        }
    }

    private val device = FakeDevice()
    private val due = 1_000L + CLIPBOARD_CLEAR_DELAY_MS

    @Test
    fun sensitiveCopyStartsTimerAndFallbackAlarm() {
        device.copy("secret")
        assertEquals(CLIPBOARD_CLEAR_DELAY_MS, device.timerDelayMs)
        assertEquals(due, device.alarmAt)
        assertEquals(due, device.stored?.dueAtMs)
    }

    @Test
    fun onlySaltedFingerprintIsStored() {
        device.copy("secret")
        val first = device.stored!!
        device.copy("secret")
        val second = device.stored!!
        assertFalse(first.toString().contains("secret"))
        assertNotEquals(first.salt, second.salt)
        assertNotEquals(first.fingerprint, second.fingerprint)
    }

    @Test
    fun timerClearsOurClipAndRemovesPendingState() {
        device.copy("secret")
        // The timer counts uptime, so it must not depend on the wall clock having reached the due time.
        ClipboardClearer(device).onTimer()
        assertNull(device.clip)
        device.assertNothingPending()
    }

    @Test
    fun alarmClearsAfterProcessDeath() {
        device.copy("secret")
        device.killProcess()
        device.nowMs = due
        device.readable = false // a background receiver cannot read the clipboard
        ClipboardClearer(device).clearIfDue()
        assertNull(device.clip)
        device.assertNothingPending()
    }

    @Test
    fun nothingHappensBeforeDueTime() {
        device.copy("secret")
        device.nowMs = due - 1
        ClipboardClearer(device).clearIfDue()
        assertEquals("secret", device.clip)
        assertEquals(due, device.alarmAt)
    }

    @Test
    fun catchUpKeepsNewerClipAndRemovesPendingState() {
        device.copy("secret")
        device.killProcess()
        device.clip = "other"
        device.nowMs = due
        ClipboardClearer(device).clearIfDue()
        assertEquals("other", device.clip)
        assertEquals(0, device.clears)
        device.assertNothingPending()
    }

    @Test
    fun nonSensitiveCopyCancelsPendingClear() {
        device.copy("secret")
        device.copy("public key", sensitive = false)
        device.assertNothingPending()
        assertEquals("public key", device.clip)
    }

    @Test
    fun clearWithoutPendingStateLeavesClipboardAlone() {
        device.clip = "other"
        ClipboardClearer(device).clearIfDue()
        ClipboardClearer(device).onTimer()
        assertEquals("other", device.clip)
    }
}
