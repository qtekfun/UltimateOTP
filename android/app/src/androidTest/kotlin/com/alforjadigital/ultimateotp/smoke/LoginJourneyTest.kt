// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.smoke

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The second device: a fresh install logs in to the account [SignUpJourneyTest] created (same
 * server process, same email and password; CI runs the two classes one after the other with an
 * uninstall in between). Email code (not required here), SRP proof of the password with
 * Argon2id parameters read from the server, device registered, vault key opened with the 24 words the
 * sign-up left behind ([AppDriver.recoveryWords]), first sync, and the codes screen.
 */
@RunWith(AndroidJUnit4::class)
class LoginJourneyTest {
    private val app = AppDriver()

    @Test
    fun logInWithPasswordAndWordsOnASecondInstall() {
        app.launch()
        app.waitFor("Log in")
        app.assertAlive("first-run screen")
        app.tap("Log in")

        app.waitFor("Send code")
        app.fill(0, app.serverUrl)
        app.fill(1, app.email)
        app.tapAfterScrolling("Send code")

        // No emailed code on this server: straight to the password.
        app.waitFor("Sign in")
        app.assertAlive("after Send code")
        app.fill(0, app.password)
        app.tapAfterScrolling("Sign in")

        // The password opened nothing: the 24 words do.
        app.waitFor("Your 24 recovery words", AppDriver.DERIVE_MS)
        app.assertAlive("after Sign in")
        val words = app.recoveryWords
        assertEquals("words left by SignUpJourneyTest", AppDriver.WORDS, words.size)
        app.fill(0, words.joinToString(" "))
        app.tapAfterScrolling("Open my codes")

        app.waitFor("Signed in. This device now syncs with your account.", AppDriver.DERIVE_MS)
        app.assertAlive("after Open my codes")
        app.tap("OK")
        app.waitFor("Codes")
        assertTrue("the account is not empty, the codes screen has loaded", !app.has("Sign in"))
        app.assertAlive("codes screen")
    }
}
