// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui

import android.app.Application
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import com.alforjadigital.ultimateotp.R
import com.alforjadigital.ultimateotp.core.sync.model.VaultItem
import com.alforjadigital.ultimateotp.screenshots.Fixtures
import com.alforjadigital.ultimateotp.ui.edit.EditContent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Changing the icon of an account from the edit screen. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class EditIconUiTest {
    @get:Rule val rule = createEmptyComposeRule()
    private val ui = Ui(rule)
    private var saved: VaultItem? = null

    private fun edit(item: VaultItem) =
        Host(rule) { EditContent(item, onSave = { saved = it }, onDelete = {}, onBack = {}) }.start(Screen.COVER)

    private fun save() {
        rule.onNodeWithText(string(R.string.save)).performScrollTo()
        ui.tap(string(R.string.save))
    }

    @Test
    fun `an included logo can be chosen for an account`() {
        edit(Fixtures.items[7])
        ui.tap(string(R.string.icon_change))
        ui.tap("1Password")
        save()
        assertEquals("1password", saved?.icon)
    }

    @Test
    fun `automatic forgets the chosen icon`() {
        edit(Fixtures.items[7].copy(icon = "github"))
        ui.tap(string(R.string.icon_change))
        ui.tap(string(R.string.icon_automatic))
        save()
        assertNull(checkNotNull(saved).icon)
    }

    @Test
    fun `editing something else keeps the icon`() {
        edit(Fixtures.items[7].copy(icon = "github"))
        save()
        assertEquals("github", saved?.icon)
    }
}
