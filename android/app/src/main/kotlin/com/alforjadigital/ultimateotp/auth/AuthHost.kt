// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.auth

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.alforjadigital.ultimateotp.R
import com.alforjadigital.ultimateotp.ui.Authenticate
import kotlinx.coroutines.delay

/** Time for the answer to a prompt that covered the app to arrive, before asking again. */
private const val ANSWER_MS = 500L

/**
 * The root-level hook of [AuthGate]: shows the authentication prompt the gate asks for, hands
 * the result back, and shows the gate's notices. Emitted once, from the app root, so no screen
 * has to know about the Keystore.
 */
@Composable
fun AuthHost(
    gate: AuthGate,
    authenticate: Authenticate,
) {
    val prompt by gate.prompt.collectAsState()
    val notice by gate.notice.collectAsState()
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(prompt, lifecycle) {
        val p = prompt ?: return@LaunchedEffect
        var asked = false
        // The vault locks when the screen goes off, and asks at once to be opened. BiometricPrompt ignores a request made
        // while the activity is stopped, and never answers it. So: only in front, and again on return if still unanswered.
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            if (asked) delay(ANSWER_MS)
            asked = true
            authenticate(p.reason, { p.succeed() }, { message -> p.fail(message) })
        }
    }
    notice?.let { n ->
        AlertDialog(
            onDismissRequest = gate::noticeShown,
            confirmButton = { TextButton(onClick = gate::noticeShown) { Text(stringResource(R.string.auth_notice_ok)) } },
            text = {
                Text(
                    stringResource(
                        when (n) {
                            Notice.Cancelled -> R.string.auth_cancelled
                            Notice.KeyLost -> R.string.auth_key_lost
                            is Notice.Failed -> R.string.auth_failed
                        },
                    ),
                )
            },
        )
    }
}
