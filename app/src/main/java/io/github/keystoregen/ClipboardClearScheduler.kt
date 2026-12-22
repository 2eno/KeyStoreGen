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
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock

/**
 * Copies secrets to the clipboard and makes sure they are cleared later, even if the process is killed.
 * [ClipboardClearer] holds the logic; this is its Android side: the pending clear (salted fingerprint +
 * due time, no secret) lives in preferences, backed by a timer and an inexact one-shot alarm that fires
 * [ClipboardClearReceiver].
 *
 * A clip the user copied in the meantime is only kept if the clipboard is readable, i.e. the app has
 * focus. In the background (timer or alarm) it cannot be read and is cleared in any case.
 */
object ClipboardClearScheduler {
    private const val PREFS = "clipboard_clear"
    private const val KEY_FINGERPRINT = "fingerprint"
    private const val KEY_SALT = "salt"
    private const val KEY_DUE = "due"

    private val handler = Handler(Looper.getMainLooper())
    private val timerToken = Any()

    fun copy(context: Context, label: String, value: String, sensitive: Boolean) {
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
        context.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
        clearer(context).onCopied(value, sensitive)
    }

    /** Call from the alarm, or once the app has window focus: without focus a newer clip is not seen. */
    fun clearIfDue(context: Context) = clearer(context).clearIfDue()

    private fun clearer(context: Context) = ClipboardClearer(AndroidEnv(context.applicationContext))

    private class AndroidEnv(private val context: Context) : ClipboardClearEnv {
        private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        private val clipboard = context.getSystemService(ClipboardManager::class.java)
        private val alarms = context.getSystemService(AlarmManager::class.java)

        override var stored: PendingClipboardClear?
            get() {
                val fingerprint = prefs.getString(KEY_FINGERPRINT, null) ?: return null
                val salt = prefs.getString(KEY_SALT, null) ?: return null
                return PendingClipboardClear(fingerprint, salt, prefs.getLong(KEY_DUE, 0L))
            }
            set(value) {
                val editor = prefs.edit().clear()
                if (value != null) {
                    editor.putString(KEY_FINGERPRINT, value.fingerprint)
                        .putString(KEY_SALT, value.salt)
                        .putLong(KEY_DUE, value.dueAtMs)
                }
                editor.apply()
            }

        override fun now() = System.currentTimeMillis()

        override fun setAlarm(dueAtMs: Long) =
            alarms.setAndAllowWhileIdle(AlarmManager.RTC, dueAtMs, alarmIntent())

        override fun cancelAlarm() = alarms.cancel(alarmIntent())

        override fun startTimer(delayMs: Long) {
            cancelTimer()
            handler.postAtTime({ clearer(context).onTimer() }, timerToken, SystemClock.uptimeMillis() + delayMs)
        }

        override fun cancelTimer() = handler.removeCallbacksAndMessages(timerToken)

        override fun readClipboard(): String? = runCatching {
            clipboard.primaryClip?.takeIf { it.itemCount > 0 }?.let { it.getItemAt(0).text?.toString() ?: "" }
        }.getOrNull()

        override fun clearClipboard() = clipboard.clearPrimaryClip()

        private fun alarmIntent(): PendingIntent = PendingIntent.getBroadcast(
            context,
            0,
            Intent(context, ClipboardClearReceiver::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }
}

class ClipboardClearReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) = ClipboardClearScheduler.clearIfDue(context)
}
