package io.github.keystoregen

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PersistableBundle

/**
 * Copies secrets to the clipboard and makes sure they are cleared later, even if the process is killed:
 * the pending clear (fingerprint + due time, no secret) is stored in preferences and an inexact one-shot
 * alarm fires [ClipboardClearReceiver]. [clearIfDue] also runs on app start to catch up on a lost alarm.
 */
object ClipboardClearScheduler {
    private const val PREFS = "clipboard_clear"
    private const val KEY_FINGERPRINT = "fingerprint"
    private const val KEY_DUE = "due"

    fun copy(context: Context, label: String, value: String, sensitive: Boolean) {
        val clipboard = context.getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText(label, value)
        if (sensitive) {
            clip.description.extras = PersistableBundle().apply {
                // The framework constant exists from API 33; older versions ignore the extra.
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                } else {
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
            }
        }
        clipboard.setPrimaryClip(clip)
        if (sensitive) schedule(context, pendingClipboardClear(value, System.currentTimeMillis()))
        else cancel(context)
    }

    private fun schedule(context: Context, pending: PendingClipboardClear) {
        // A newer copy replaces the pending clear (same PendingIntent, same prefs keys).
        prefs(context).edit().putString(KEY_FINGERPRINT, pending.fingerprint).putLong(KEY_DUE, pending.dueAtMs).apply()
        context.getSystemService(AlarmManager::class.java)
            .setAndAllowWhileIdle(AlarmManager.RTC, pending.dueAtMs, alarmIntent(context))
    }

    private fun cancel(context: Context) {
        context.getSystemService(AlarmManager::class.java).cancel(alarmIntent(context))
        prefs(context).edit().clear().apply()
    }

    private fun load(context: Context): PendingClipboardClear? {
        val p = prefs(context)
        val fp = p.getString(KEY_FINGERPRINT, null) ?: return null
        return PendingClipboardClear(fp, p.getLong(KEY_DUE, 0L))
    }

    /** Clears the clipboard if a pending clear exists and is due (or [force]d) and the clip is still ours. */
    fun clearIfDue(context: Context, force: Boolean = false) {
        val pending = load(context) ?: return
        if (!force && !pending.isDue(System.currentTimeMillis())) return
        val clipboard = context.getSystemService(ClipboardManager::class.java)
        val current = runCatching {
            clipboard.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
        }.getOrNull()
        if (pending.shouldClear(current)) clipboard.clearPrimaryClip()
        cancel(context)
    }

    private fun prefs(context: Context) = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun alarmIntent(context: Context): PendingIntent = PendingIntent.getBroadcast(
        context.applicationContext,
        0,
        Intent(context.applicationContext, ClipboardClearReceiver::class.java),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )
}

class ClipboardClearReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) = ClipboardClearScheduler.clearIfDue(context)
}
