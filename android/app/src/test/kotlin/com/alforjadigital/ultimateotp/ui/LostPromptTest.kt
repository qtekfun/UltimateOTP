// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui

import android.app.Application
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.alforjadigital.ultimateotp.auth.AuthGate
import com.alforjadigital.ultimateotp.auth.AuthHost
import com.alforjadigital.ultimateotp.auth.GateResult
import com.alforjadigital.ultimateotp.core.vault.secure.AuthenticationRequiredException
import com.alforjadigital.ultimateotp.screenshots.ComposeActivityRule
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * A prompt the system dropped without an answer: BiometricPrompt does that when it is asked while
 * the activity is stopped, which is what happened when the screen went off and the vault locked.
 * Every later unlock, and every sync, then waited for that answer until the app was restarted.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class LostPromptTest {
    @get:Rule(order = 0)
    val activity = ComposeActivityRule()

    @get:Rule(order = 1)
    val rule = createComposeRule()

    private val gate = AuthGate()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
    private val screen =
        object : LifecycleOwner {
            val registry = LifecycleRegistry(this)
            override val lifecycle: Lifecycle get() = registry
        }

    /** The answers still to be given, one for each time the prompt was asked for. */
    private val asked = mutableListOf<() -> Unit>()
    private var open = false
    private var result: GateResult<Unit>? = null

    @After
    fun tearDown() = scope.cancel()

    private fun moveTo(state: Lifecycle.State) {
        rule.runOnUiThread { screen.registry.currentState = state }
        rule.waitForIdle()
    }

    private fun start(state: Lifecycle.State) {
        rule.runOnUiThread { screen.registry.currentState = state }
        rule.setContent {
            CompositionLocalProvider(LocalLifecycleOwner provides screen) {
                AuthHost(gate) { _, onSuccess, _ ->
                    asked += {
                        open = true
                        onSuccess()
                    }
                }
            }
        }
        rule.runOnUiThread {
            scope.launch { result = gate.run { if (!open) throw AuthenticationRequiredException() } }
        }
        rule.waitForIdle()
    }

    private fun answer() {
        rule.runOnUiThread { asked.last()() }
        rule.waitForIdle()
        assertEquals(GateResult.Done(Unit), result)
    }

    @Test
    fun `nothing is asked while the app is not in front, and it is asked on return`() {
        start(Lifecycle.State.CREATED)
        assertEquals(0, asked.size)
        moveTo(Lifecycle.State.STARTED)
        assertEquals(0, asked.size)
        moveTo(Lifecycle.State.RESUMED)
        assertEquals(1, asked.size)
        answer()
    }

    @Test
    fun `a prompt that was dropped is asked again on return`() {
        start(Lifecycle.State.RESUMED)
        assertEquals(1, asked.size)
        moveTo(Lifecycle.State.CREATED)
        moveTo(Lifecycle.State.RESUMED)
        rule.mainClock.advanceTimeBy(1_000)
        rule.waitForIdle()
        assertEquals(2, asked.size)
        answer()
    }

    @Test
    fun `asking again shows a dropped prompt at once and one answer is enough`() {
        start(Lifecycle.State.RESUMED)
        rule.runOnUiThread { gate.askAgain() }
        rule.waitForIdle()
        assertEquals(2, asked.size)
        answer()
        rule.runOnUiThread { gate.askAgain() }
        rule.waitForIdle()
        assertEquals("nothing is pending", 2, asked.size)
    }
}
