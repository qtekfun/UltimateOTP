// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.util

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Clears a copied code when its time is up even if Android ended the app meanwhile (see [SecureClipboard]). */
class ClipboardClearReceiver : BroadcastReceiver() {
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) = SecureClipboard.clearIfOurs(context)
}
