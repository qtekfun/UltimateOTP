// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui

import android.app.Application
import android.content.Context
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.room3.Room
import androidx.sqlite.driver.AndroidSQLiteDriver
import androidx.test.core.app.ApplicationProvider
import com.alforjadigital.ultimateotp.R
import com.alforjadigital.ultimateotp.auth.AuthGate
import com.alforjadigital.ultimateotp.core.crypto.Sodium
import com.alforjadigital.ultimateotp.core.otp.OtpAuthUri
import com.alforjadigital.ultimateotp.core.vault.VaultRepository
import com.alforjadigital.ultimateotp.core.vault.db.VaultDatabase
import com.alforjadigital.ultimateotp.core.vault.secure.InMemorySecretStore
import com.alforjadigital.ultimateotp.features.DuplicatesScreen
import com.alforjadigital.ultimateotp.features.DuplicatesViewModel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Clean duplicates: identical entries go with one button, different ones wait for a choice. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class DuplicatesScreenUiTest {
    @get:Rule val rule = createEmptyComposeRule()
    private val ui = Ui(rule)
    private val calls = mutableListOf<String>()
    private lateinit var db: VaultDatabase
    private lateinit var vault: VaultRepository
    private lateinit var model: DuplicatesViewModel

    private val host = Host(rule) { DuplicatesScreen(onBack = { calls += "back" }, model = model) }

    @Before
    fun setUp() {
        Sodium.init()
        val context = ApplicationProvider.getApplicationContext<Context>()
        db = Room.inMemoryDatabaseBuilder<VaultDatabase>(context).setDriver(AndroidSQLiteDriver()).build()
        vault = VaultRepository(db.dao(), InMemorySecretStore())
        runBlocking { vault.create() }
        model = DuplicatesViewModel(vault, AuthGate())
    }

    @After
    fun tearDown() {
        db.close()
    }

    private fun add(
        name: String,
        notes: String = "",
    ) = runBlocking { vault.add(OtpAuthUri.parse("otpauth://totp/$name:u?secret=JBSWY3DPEHPK3PXP&issuer=$name"), notes) }

    @Test
    fun `without duplicates it says so`() {
        add("Alpha")
        host.start(Screen.COVER)
        ui.waitFor(string(R.string.duplicates_none))
    }

    @Test
    fun `identical entries are cleaned and different ones wait for a choice`() {
        add("Alpha")
        add("Alpha")
        add("Alpha", notes = "old phone")
        host.start(Screen.COVER)
        val clean =
            ApplicationProvider.getApplicationContext<Context>().resources.getQuantityString(R.plurals.duplicates_clean, 1, 1)
        ui.waitFor(clean)
        ui.see(noted("old phone"))
        rule.onAllNodesWithText(clean)[0].performScrollTo().performClick()
        // Waits on the screen: reading the vault here would block the thread that the cleaning needs.
        rule.waitUntil(WAIT_MS) { rule.onAllNodesWithText(clean).fetchSemanticsNodes().isEmpty() }
        assertEquals(listOf("", "old phone"), runBlocking { vault.items.first() }.map { it.notes }.sorted())

        rule.onAllNodesWithText(string(R.string.duplicates_keep))[1].performScrollTo().performClick()
        ui.waitFor(string(R.string.duplicates_none))
        assertEquals(1, runBlocking { vault.items.first() }.size)
        assertEquals(2, runBlocking { vault.trashed.first() }.size)
    }

    private fun noted(value: String): String {
        val context = ApplicationProvider.getApplicationContext<Context>()
        return context.getString(R.string.duplicates_line, string(R.string.notes), value)
    }

    private companion object {
        const val WAIT_MS = 30_000L
    }
}
