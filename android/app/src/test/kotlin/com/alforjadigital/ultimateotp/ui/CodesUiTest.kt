// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.dp
import com.alforjadigital.ultimateotp.R
import com.alforjadigital.ultimateotp.screenshots.Fixtures
import com.alforjadigital.ultimateotp.ui.codes.AddMode
import com.alforjadigital.ultimateotp.ui.codes.CodesActions
import com.alforjadigital.ultimateotp.ui.codes.CodesContent
import com.alforjadigital.ultimateotp.ui.codes.CodesUi
import com.alforjadigital.ultimateotp.ui.codes.SyncIndicator
import com.alforjadigital.ultimateotp.ui.components.currentWidthClass
import com.alforjadigital.ultimateotp.ui.settings.ServerRelease
import com.alforjadigital.ultimateotp.ui.settings.SettingsActions
import com.alforjadigital.ultimateotp.ui.settings.SettingsContent
import com.alforjadigital.ultimateotp.util.Settings
import com.alforjadigital.ultimateotp.util.ThemeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** The "+" menu, the account shown large on a phone, and what Settings do in place. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class CodesUiTest {
    @get:Rule val rule = createEmptyComposeRule()
    private val ui = Ui(rule)
    private var state by mutableStateOf(CodesUi(sync = SyncIndicator.SYNCED))
    private var items by mutableStateOf(Fixtures.items)
    private val added = mutableListOf<AddMode>()

    private val codes =
        Host(rule) {
            CodesContent(
                items = items,
                now = Fixtures.NOW,
                ui = state,
                on =
                    CodesActions(
                        onAdd = { added += it },
                        onAddMenu = { state = state.copy(addMenu = it) },
                        onMenu = { state = state.copy(menuId = it) },
                        onDetail = { state = state.copy(menuId = null, detailId = it) },
                    ),
                widthClass = currentWidthClass(),
            )
        }

    @Test
    fun `the add button opens into the three ways to add`() {
        codes.start(Screen.COVER)
        rule.onNodeWithContentDescription(string(R.string.add_account)).performClick()
        listOf(R.string.add_scan_title, R.string.add_manual_title, R.string.add_import_title).forEach { ui.tap(string(it)) }
        assertEquals(listOf(AddMode.SCAN, AddMode.MANUAL, AddMode.IMPORT), added)
        rule.onNodeWithContentDescription(string(R.string.close_menu)).performClick()
        assertEquals(false, state.addMenu)
    }

    @Test
    fun `with no accounts scanning is one tap away`() {
        items = emptyList()
        codes.start(Screen.COVER)
        ui.tap(string(R.string.add_scan_title))
        assertEquals(listOf(AddMode.SCAN), added)
    }

    @Test
    fun `an account is shown large from its menu and closed with back`() {
        val item = Fixtures.items[2]
        state = state.copy(menuId = item.id)
        codes.start(Screen.COVER)
        ui.tap(string(R.string.menu_detail))
        assertEquals(item.id, state.detailId)
        ui.see(string(R.string.copy_code))
        rule.onNodeWithContentDescription(string(R.string.back)).performClick()
        assertNull(state.detailId)
    }

    @Test
    fun `removing the last account of the chosen tag shows the whole list again`() {
        state = state.copy(grid = true, tag = "Dev")
        codes.start(Screen.COVER)
        ui.see("GitHub")
        rule.onNodeWithText("Cloudflare").assertDoesNotExist()
        items = Fixtures.items.drop(1)
        rule.waitForIdle()
        ui.see("Cloudflare")
    }

    @Test
    fun `a tag nobody has does not hide the list beside the detail`() {
        state = state.copy(grid = true, tag = "Dev")
        items = Fixtures.items.drop(1)
        codes.start(Screen.INNER)
        ui.see("Cloudflare")
    }

    @Test
    fun `compact cards show more accounts and keep their codes`() {
        codes.start(Screen.COVER)
        val normal = rule.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsActions.OnLongClick)).fetchSemanticsNodes().size
        state = state.copy(compact = true)
        rule.waitForIdle()
        val cards = rule.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsActions.OnLongClick)).fetchSemanticsNodes()
        assertTrue("$normal -> ${cards.size}", cards.size > normal)
        val touch = with(cards.first().layoutInfo.density) { 48.dp.toPx() }
        assertTrue(cards.dropLast(1).all { it.size.height >= touch })
    }

    @Test
    fun `settings show the release of the server and turn on the compact cards`() {
        var settings by mutableStateOf(Settings())
        var release by mutableStateOf<ServerRelease>(ServerRelease.Known("0.10.0"))
        Host(rule) {
            SettingsContent(
                settings = settings,
                statusText = null,
                version = "0.10.1",
                language = "",
                server = "https://otp.example.org",
                serverRelease = release,
                actions = SettingsActions(onCompactCards = { settings = settings.copy(compactCards = it) }),
            )
        }.start(Screen.COVER)
        rule.onNodeWithText(string(R.string.compact_title)).performScrollTo().performClick()
        assertTrue(settings.compactCards)
        rule.onNodeWithText(string(R.string.about_version, "0.10.1")).performScrollTo()
        rule.onNodeWithText(string(R.string.about_version, "0.10.0")).performScrollTo()
        release = ServerRelease.Old
        rule.waitForIdle()
        rule.onNodeWithText(string(R.string.about_server_old)).performScrollTo()
    }

    @Test
    fun `settings sync now, open the recovery words and change the theme in place`() {
        val calls = mutableListOf<String>()
        var settings by mutableStateOf(Settings())
        Host(rule) {
            SettingsContent(
                settings = settings,
                statusText = null,
                version = "test",
                language = "",
                sync = SyncIndicator.SYNCED,
                server = "https://otp.example.org",
                actions =
                    SettingsActions(
                        onSyncNow = { calls += "sync" },
                        onRecoveryKey = { calls += "words" },
                        onThemeMode = { settings = settings.copy(themeMode = it) },
                    ),
            )
        }.start(Screen.COVER)
        ui.see("https://otp.example.org")
        rule.onNodeWithContentDescription(string(R.string.sync_now)).performClick()
        rule.onNodeWithText(string(R.string.recovery_words)).performScrollTo().performClick()
        assertEquals(listOf("sync", "words"), calls)
        rule.onNodeWithText(string(R.string.theme_dark)).performScrollTo().performClick()
        rule.waitForIdle()
        assertEquals(ThemeMode.DARK, settings.themeMode)
    }
}
