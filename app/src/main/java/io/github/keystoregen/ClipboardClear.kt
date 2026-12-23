package io.github.keystoregen

import java.security.MessageDigest
import java.security.SecureRandom

/** How long a sensitive clipboard entry stays before we try to clear it. */
const val CLIPBOARD_CLEAR_DELAY_MS = 60_000L

/**
 * Decides whether a scheduled clipboard clear should go ahead.
 *
 * [current] is the text of the primary clip right now, or null if it is empty or cannot be read
 * (Android 10+ hides the clipboard from apps that are not in the foreground). Clear only when it
 * still holds [copied], so a clip the user copied in the meantime is left alone. An unreadable
 * clipboard is cleared: leaving the secret there is the worse outcome.
 */
fun shouldClearClipboard(copied: String, current: String?): Boolean = current == null || current == copied

/** What survives process death: a salted fingerprint of what we copied, never the secret, and when to clear it. */
data class PendingClipboardClear(val fingerprint: String, val salt: String, val dueAtMs: Long)

private fun clipboardFingerprint(value: String, salt: String): String =
    MessageDigest.getInstance("SHA-256").digest((salt + value).toByteArray()).toHex()

private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }

/** The platform operations behind [ClipboardClearer]. */
interface ClipboardClearEnv {
    /** Persisted across process death. */
    var stored: PendingClipboardClear?
    fun now(): Long
    fun setAlarm(dueAtMs: Long)
    fun cancelAlarm()
    fun startTimer(delayMs: Long)
    fun cancelTimer()

    /** Text of the primary clip, "" for a clip without text, null if it is empty or cannot be read. */
    fun readClipboard(): String?
    fun clearClipboard()
}

/**
 * Schedules and performs clipboard clears. An in-process timer is the primary path because it is on
 * time; the alarm may be delivered much later and only covers process death.
 */
class ClipboardClearer(private val env: ClipboardClearEnv) {
    /** A newer sensitive copy replaces the pending clear, a non-sensitive one cancels it. */
    fun onCopied(value: String, sensitive: Boolean) {
        if (!sensitive) return cancel()
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }.toHex()
        val dueAtMs = env.now() + CLIPBOARD_CLEAR_DELAY_MS
        env.stored = PendingClipboardClear(clipboardFingerprint(value, salt), salt, dueAtMs)
        env.setAlarm(dueAtMs)
        env.startTimer(CLIPBOARD_CLEAR_DELAY_MS)
    }

    /** The timer has run for the full delay, whatever the wall clock says. */
    fun onTimer() {
        clear(env.stored ?: return)
    }

    /** For the alarm, and to catch up on a lost alarm (reboot, force stop) once the app has focus. */
    fun clearIfDue() {
        val pending = env.stored ?: return
        if (env.now() >= pending.dueAtMs) clear(pending)
    }

    private fun clear(pending: PendingClipboardClear) {
        val current = env.readClipboard()?.let { clipboardFingerprint(it, pending.salt) }
        if (shouldClearClipboard(pending.fingerprint, current)) env.clearClipboard()
        cancel()
    }

    private fun cancel() {
        env.cancelTimer()
        env.cancelAlarm()
        env.stored = null
    }
}
