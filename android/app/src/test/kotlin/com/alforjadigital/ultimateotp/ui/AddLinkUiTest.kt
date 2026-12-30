// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui

import android.app.Application
import android.content.Context
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.performClick
import androidx.room3.Room
import androidx.sqlite.driver.AndroidSQLiteDriver
import androidx.test.core.app.ApplicationProvider
import com.alforjadigital.ultimateotp.R
import com.alforjadigital.ultimateotp.auth.AuthGate
import com.alforjadigital.ultimateotp.core.crypto.Sodium
import com.alforjadigital.ultimateotp.core.vault.VaultRepository
import com.alforjadigital.ultimateotp.core.vault.VaultTransfer
import com.alforjadigital.ultimateotp.core.vault.db.VaultDatabase
import com.alforjadigital.ultimateotp.core.vault.secure.InMemorySecretStore
import com.alforjadigital.ultimateotp.ui.add.AddScreen
import com.alforjadigital.ultimateotp.ui.add.AddViewModel
import com.alforjadigital.ultimateotp.ui.codes.AddMode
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

/** An `otpauth://` link that another app opened: shown first, added only if accepted. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AddLinkUiTest {
    @get:Rule val rule = createEmptyComposeRule()
    private val ui = Ui(rule)
    private lateinit var db: VaultDatabase
    private lateinit var vault: VaultRepository
    private lateinit var model: AddViewModel
    private var done = 0

    private val host =
        Host(rule) {
            AddScreen(
                initialLink = "otpauth://totp/Bank:me?secret=JBSWY3DPEHPK3PXP&issuer=Bank",
                initialMode = AddMode.MANUAL,
                onDone = { done++ },
                onSyncLink = {},
                model = model,
            )
        }

    @Before
    fun setUp() {
        Sodium.init()
        val context = ApplicationProvider.getApplicationContext<Context>()
        db = Room.inMemoryDatabaseBuilder<VaultDatabase>(context).setDriver(AndroidSQLiteDriver()).build()
        vault = VaultRepository(db.dao(), InMemorySecretStore())
        runBlocking { vault.create() }
        model = AddViewModel(context, vault, VaultTransfer(vault), AuthGate())
    }

    @After
    fun tearDown() = db.close()

    private fun entries() = runBlocking { vault.items.first().map { it.otp.issuer } }

    @Test
    fun `nothing is added before the user accepts`() {
        host.start(Screen.entries.first())
        ui.waitFor(string(R.string.link_add_title))
        assertEquals(emptyList<String>(), entries())
        ui.tap(string(R.string.cancel))
        assertEquals(1, done)
        assertEquals(emptyList<String>(), entries())
    }

    @Test
    fun `an accepted link is added once`() {
        host.start(Screen.entries.first())
        ui.waitFor(string(R.string.link_add_title))
        rule.onNode(hasText(string(R.string.link_add_confirm)) and hasAnyAncestor(isDialog())).performClick()
        rule.waitUntil(10_000) {
            rule.waitForIdle() // The entry is saved on the main thread, which waitUntil alone does not run.
            done == 1
        }
        assertEquals(listOf("Bank"), entries())
    }
}
