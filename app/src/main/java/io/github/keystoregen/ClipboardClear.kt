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
