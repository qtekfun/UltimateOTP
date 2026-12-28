// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.util

import android.util.Log

private const val TAG = "UotpUnexpected"

/**
 * A failure that the screens only show as "something went wrong": its type and where it happened, for the
 * system log. Never its message, which may quote what was being read.
 */
fun logUnexpected(error: Throwable) {
    generateSequence(error) { it.cause }.take(MAX_CAUSES).forEach { e ->
        Log.e(TAG, (listOf(e.javaClass.name) + e.stackTrace.take(MAX_FRAMES).map { "  at $it" }).joinToString("\n"))
    }
}

private const val MAX_CAUSES = 4
private const val MAX_FRAMES = 12
