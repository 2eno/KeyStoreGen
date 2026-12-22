package io.github.keystoregen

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

/** SHA-256 of [value] as hex. Only this is persisted for a pending clear, never the secret itself. */
fun clipboardFingerprint(value: String): String =
    java.security.MessageDigest.getInstance("SHA-256").digest(value.toByteArray())
        .joinToString("") { "%02x".format(it) }

/** A clipboard clear that must survive process death: what we copied (fingerprint) and when to clear it. */
data class PendingClipboardClear(val fingerprint: String, val dueAtMs: Long)

fun pendingClipboardClear(value: String, nowMs: Long, delayMs: Long = CLIPBOARD_CLEAR_DELAY_MS) =
    PendingClipboardClear(clipboardFingerprint(value), nowMs + delayMs)

/** True once the pending clear is due, so a missed alarm (reboot, killed process) is caught up on app start. */
fun PendingClipboardClear.isDue(nowMs: Long): Boolean = nowMs >= dueAtMs

/** Fingerprint variant of [shouldClearClipboard], for when only the hash survived process death. */
fun PendingClipboardClear.shouldClear(current: String?): Boolean =
    current == null || clipboardFingerprint(current) == fingerprint
