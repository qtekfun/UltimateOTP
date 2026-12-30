// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.util

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PersistableBundle
import android.os.SystemClock
import com.alforjadigital.ultimateotp.di.AppScope
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Copies a code marked as sensitive (no clipboard preview on Android 13+) and clears it after
 * the configured delay if it is still ours.
 */
@Singleton
class SecureClipboard
    @Inject
    constructor(
        @ApplicationContext private val context: Context,
        @AppScope private val scope: CoroutineScope,
        private val settings: AppSettings,
    ) {
        private var clearJob: Job? = null

        fun copy(code: String) {
            val clipboard = context.getSystemService(ClipboardManager::class.java) ?: return
            val clip = ClipData.newPlainText(LABEL, code)
            clip.description.extras = PersistableBundle().apply { putBoolean(EXTRA_IS_SENSITIVE, true) }
            clipboard.setPrimaryClip(clip)
            clearJob?.cancel()
            clearJob =
                scope.launch {
                    val wait = settings.current().clipboardClearSeconds * MILLIS
                    // The timer of this process is the exact one; the alarm is for when the process is gone.
                    alarms()?.set(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + wait + ALARM_SLACK, clearIntent())
                    delay(wait)
                    launch(Dispatchers.Main) {
                        clearIfOurs(context)
                        alarms()?.cancel(clearIntent())
                    }
                }
        }

        private fun alarms(): AlarmManager? = context.getSystemService(AlarmManager::class.java)

        private fun clearIntent(): PendingIntent =
            PendingIntent.getBroadcast(
                context,
                0,
                Intent(context, ClipboardClearReceiver::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

        companion object {
            fun clearIfOurs(context: Context) {
                val clipboard = context.getSystemService(ClipboardManager::class.java) ?: return
                // In the background the description may be unreadable (Android 10+); clear anyway then,
                // since a code must not outlive its delay.
                val label = runCatching { clipboard.primaryClipDescription?.label }.getOrNull()
                if (label != null && label != LABEL) return
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    clipboard.clearPrimaryClip()
                } else {
                    clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            }

            private const val LABEL = "UltimateOTP code"
            private const val MILLIS = 1000L
            private const val ALARM_SLACK = 5_000L

            // ClipDescription.EXTRA_IS_SENSITIVE (API 33); the literal works on every version.
            private val EXTRA_IS_SENSITIVE: String =
                if (Build.VERSION.SDK_INT >=
                    Build.VERSION_CODES.TIRAMISU
                ) {
                    ClipDescription.EXTRA_IS_SENSITIVE
                } else {
                    "android.content.extra.IS_SENSITIVE"
                }
        }
    }
