// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.smoke

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The app with no server at all: start, "Use without a server", add an entry from an `otpauth://`
 * URI (Paste tab), see its code, and open the settings. No network is involved, so this is the
 * release build's own code (R8, JNA, Room, serialization, Compose) and nothing else.
 */
@RunWith(AndroidJUnit4::class)
class OfflineJourneyTest {
    private val app = AppDriver()

    @Test
    fun startAddAnEntryAndSeeItsCode() {
        app.launch()
        app.waitFor("Use without a server")
        app.assertAlive("first-run screen")
        app.tap("Use without a server")

        app.waitFor("Codes")
        app.assertAlive("empty codes screen")
        assertTrue(app.has("No accounts yet"))

        app.addFirstEntry("otpauth://totp/Smoke:alice@example.org?secret=JBSWY3DPEHPK3PXP&issuer=Smoke&period=30&digits=6")

        // Back on the list: issuer, account and a six digit code, read out digit by digit.
        val card = app.waitForCard("alice@example.org")
        assertTrue("issuer and a six digit code: $card", "Smoke" in card && Regex("""\d( \d){5}""").containsMatchIn(card))
        app.assertAlive("codes screen with an entry")

        // The settings screen draws; export and import are in ExportImportJourneyTest.
        app.openSettings()
        app.scrollTo("Encrypted export")
        app.assertAlive("settings")
    }
}
