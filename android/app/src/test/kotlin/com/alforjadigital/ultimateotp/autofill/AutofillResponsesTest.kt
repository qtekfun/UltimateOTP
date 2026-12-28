// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.autofill

import android.app.Application
import android.content.Context
import android.view.View
import androidx.room3.Room
import androidx.sqlite.driver.AndroidSQLiteDriver
import androidx.test.core.app.ApplicationProvider
import com.alforjadigital.ultimateotp.core.crypto.Sodium
import com.alforjadigital.ultimateotp.core.otp.OtpAuthUri
import com.alforjadigital.ultimateotp.core.support.autofill.KnownBrowsers
import com.alforjadigital.ultimateotp.core.vault.VaultRepository
import com.alforjadigital.ultimateotp.core.vault.db.VaultDatabase
import com.alforjadigital.ultimateotp.core.vault.secure.InMemorySecretStore
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AutofillResponsesTest {
    private lateinit var context: Context
    private lateinit var db: VaultDatabase
    private lateinit var vault: VaultRepository

    @Before
    fun setUp() {
        Sodium.init()
        context = ApplicationProvider.getApplicationContext()
        db = Room.inMemoryDatabaseBuilder<VaultDatabase>(context).setDriver(AndroidSQLiteDriver()).build()
        vault = VaultRepository(db.dao(), InMemorySecretStore())
        runBlocking { vault.create() }
    }

    @After
    fun tearDown() = db.close()

    private fun add(issuer: String) =
        runBlocking { vault.add(OtpAuthUri.parse("otpauth://totp/$issuer:u?secret=JBSWY3DPEHPK3PXP&issuer=$issuer")) }

    @Test
    fun `candidates carry the id and issuer of every entry`() {
        val items = listOf(add("GitHub"), add("Dropbox"))
        val candidates = AutofillResponses.candidates(items)
        assertEquals(items.map { it.id.toString() }, candidates.map { it.id })
    }

    @Test
    fun `matching never matches the app itself and ignores a package for web forms`() {
        val items = listOf(add("GitHub"))
        val own = "com.alforjadigital.ultimateotp"
        assertEquals(emptyList<Any>(), AutofillResponses.matches(items, FormOrigin(own, null, false), own))
        assertEquals(emptyList<Any>(), AutofillResponses.matches(items, FormOrigin("com.github.android", "example.com", true), own))
    }

    private fun offers(
        issuer: String,
        associations: List<String>,
        origin: FormOrigin,
    ): List<Boolean> {
        val item = add(issuer).copy(autofill = associations)
        return AutofillResponses.matches(listOf(item), origin, "own").map { it.confirm }
    }

    @Test
    fun `only what the user associated is filled without asking`() {
        val chrome = FormOrigin("com.android.chrome", "github.com", knownBrowser = true)
        assertEquals(listOf(false), offers("GitHub", listOf("github.com"), chrome))
        assertEquals(listOf(true), offers("GitHub", emptyList(), chrome))
        assertEquals(listOf(true), offers("GitHub", emptyList(), FormOrigin("com.github.evil", null, false)))
        assertEquals(listOf(false), offers("GitHub", listOf("com.github.android"), FormOrigin("com.github.android", null, false)))
    }

    @Test
    fun `an app that is not a known browser is not believed about its page`() {
        val liar = FormOrigin("com.example.game", "github.com", knownBrowser = false)
        assertEquals(listOf(true), offers("GitHub", listOf("github.com"), liar))
        assertEquals(listOf(false), offers("GitHub", listOf("com.example.game"), liar))
    }

    @Test
    fun `a browser is known by its signature, not by its name`() {
        val chrome = "com.android.chrome"
        val real = KnownBrowsers.certificates(chrome).first()
        assertTrue(FormOrigin.isKnownBrowser(chrome) { real in it })
        assertFalse(FormOrigin.isKnownBrowser(chrome) { "00".repeat(32) in it })
        assertFalse(FormOrigin.isKnownBrowser("com.example.browser") { true })
    }

    @Test
    fun `the unlock and dataset responses are built, an empty one is not`() {
        val item = add("GitHub")
        val origin = FormOrigin("com.example", null, false)
        val fields = listOf(View(context), View(context)).map { requireNotNull(it.autofillId) }
        assertNotNull(AutofillResponses.unlockResponse(context, fields, origin))
        assertNotNull(
            AutofillResponses.datasetsResponse(
                context,
                listOf(item, add("Dropbox")).map {
                    AutofillResponses.Offer(it, true)
                },
                fields,
                origin,
            ),
        )
        assertNull(AutofillResponses.datasetsResponse(context, emptyList(), fields, origin))
        assertNull(AutofillResponses.datasetsResponse(context, listOf(AutofillResponses.Offer(item, false)), emptyList(), origin))
    }
}
