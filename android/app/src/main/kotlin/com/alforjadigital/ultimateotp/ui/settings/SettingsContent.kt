// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui.settings

import android.os.Build
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Sort
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.ColorLens
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Contrast
import androidx.compose.material.icons.filled.CopyAll
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.DensitySmall
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.FileUpload
import androidx.compose.material.icons.filled.Gavel
import androidx.compose.material.icons.filled.GridView
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.ManageAccounts
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonGroupDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LargeTopAppBar
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.ToggleButton
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.alforjadigital.ultimateotp.R
import com.alforjadigital.ultimateotp.core.sync.model.SortMode
import com.alforjadigital.ultimateotp.ui.codes.SyncIndicator
import com.alforjadigital.ultimateotp.ui.codes.syncVisual
import com.alforjadigital.ultimateotp.ui.components.IconBadge
import com.alforjadigital.ultimateotp.ui.components.SettingsGroup
import com.alforjadigital.ultimateotp.ui.components.SettingsRow
import com.alforjadigital.ultimateotp.ui.components.SettingsSwitchRow
import com.alforjadigital.ultimateotp.ui.components.UotpLogo
import com.alforjadigital.ultimateotp.ui.components.WidthClass
import com.alforjadigital.ultimateotp.ui.components.currentWidthClass
import com.alforjadigital.ultimateotp.ui.components.segment
import com.alforjadigital.ultimateotp.ui.icons.IconPack
import com.alforjadigital.ultimateotp.ui.theme.ContentMaxWidth
import com.alforjadigital.ultimateotp.ui.theme.Space
import com.alforjadigital.ultimateotp.util.AppLanguage
import com.alforjadigital.ultimateotp.util.Settings
import com.alforjadigital.ultimateotp.util.ThemeMode

/** What the settings screen can ask for. */
data class SettingsActions(
    val onBack: () -> Unit = {},
    val onSync: () -> Unit = {},
    val onSyncNow: () -> Unit = {},
    val onRecoveryKey: () -> Unit = {},
    val onSessions: () -> Unit = {},
    val onLockTimeout: (Int) -> Unit = {},
    val onClipboardClear: (Int) -> Unit = {},
    val onHideCodes: (Boolean) -> Unit = {},
    val onThemeMode: (ThemeMode) -> Unit = {},
    val onAmoled: (Boolean) -> Unit = {},
    val onDynamicColor: (Boolean) -> Unit = {},
    val onGridLayout: (Boolean) -> Unit = {},
    val onCompactCards: (Boolean) -> Unit = {},
    val onSortMode: (SortMode) -> Unit = {},
    val onLanguage: (String) -> Unit = {},
    val onExportEncrypted: () -> Unit = {},
    val onExportPlain: () -> Unit = {},
    val onImport: () -> Unit = {},
    val onTrash: () -> Unit = {},
    val onDuplicates: () -> Unit = {},
    val onAccount: () -> Unit = {},
    val onAutofillSettings: () -> Unit = {},
    val onAutofillAssociations: () -> Unit = {},
    val onShareLog: () -> Unit = {},
    val onSaveLog: () -> Unit = {},
    val onClearLog: () -> Unit = {},
)

/** What is known of the release of the server. */
sealed interface ServerRelease {
    data object Asking : ServerRelease

    data class Known(
        val version: String,
    ) : ServerRelease

    /** It answers, but it is from before it could say its version. */
    data object Old : ServerRelease

    data object Unreachable : ServerRelease
}

private const val LOCK_NEVER = -1

/** The stored values of core.support LockTimeout: seconds, -1 for never. */
private val LOCK_CHOICES = listOf(0, 30, 60, 300, LOCK_NEVER)
private val CLIPBOARD_CHOICES = listOf(10, 30, 60, 120)

private enum class Picker { LOCK, CLIPBOARD, LANGUAGE, SORT }

/** Settings, stateless: grouped sections with icons (Security, Sync, Appearance, Data, About). */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsContent(
    settings: Settings,
    statusText: String?,
    version: String,
    language: String,
    actions: SettingsActions,
    modifier: Modifier = Modifier,
    autofillEnabled: Boolean = false,
    sync: SyncIndicator = SyncIndicator.LOCAL,
    server: String? = null,
    serverRelease: ServerRelease? = null,
) {
    var picker by rememberSaveable { mutableStateOf<Picker?>(null) }
    val scroll = TopAppBarDefaults.exitUntilCollapsedScrollBehavior()
    Scaffold(
        modifier = modifier.nestedScroll(scroll.nestedScrollConnection),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            LargeTopAppBar(
                title = { Text(stringResource(R.string.settings)) },
                navigationIcon = {
                    IconButton(onClick = actions.onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, stringResource(R.string.back)) }
                },
                scrollBehavior = scroll,
                colors =
                    TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.background,
                        scrolledContainerColor = MaterialTheme.colorScheme.surfaceContainer,
                    ),
            )
        },
    ) { padding ->
        // Unfolded (expanded width) the groups fill two columns instead of one 640 dp strip.
        val expanded = currentWidthClass() == WidthClass.EXPANDED
        val first: @Composable () -> Unit = {
            SyncCard(sync, server, actions)
            SyncGroup(hasAccount = server != null, actions)
            SecurityGroup(settings, actions) { picker = it }
            AutofillGroup(autofillEnabled, actions)
        }
        val second: @Composable () -> Unit = {
            AppearanceGroup(settings, language, actions) { picker = it }
            DataGroup(statusText, actions)
            DiagnosticsGroup(actions)
            AboutGroup(version, serverRelease)
        }
        Box(Modifier.padding(padding), contentAlignment = Alignment.TopCenter) {
            val scrolling =
                Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = Space.Gutter, vertical = Space.Sm)
            if (expanded) {
                Row(
                    scrolling.widthIn(max = ContentMaxWidth * 2),
                    horizontalArrangement = Arrangement.spacedBy(Space.Xl),
                ) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(Space.Xl)) { first() }
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(Space.Xl)) { second() }
                }
            } else {
                Column(
                    scrolling.widthIn(max = ContentMaxWidth),
                    verticalArrangement = Arrangement.spacedBy(Space.Xl),
                ) {
                    first()
                    second()
                }
            }
        }
    }
    when (picker) {
        Picker.LOCK -> {
            ChoiceDialog(
                title = stringResource(R.string.lock_timeout_title),
                options = LOCK_CHOICES.map { it to durationText(it) },
                selected = settings.lockTimeoutSeconds,
                onSelect = {
                    actions.onLockTimeout(it)
                    picker = null
                },
                onDismiss = { picker = null },
            )
        }

        Picker.CLIPBOARD -> {
            ChoiceDialog(
                title = stringResource(R.string.clipboard_title),
                options = CLIPBOARD_CHOICES.map { it to durationText(it) },
                selected = settings.clipboardClearSeconds,
                onSelect = {
                    actions.onClipboardClear(it)
                    picker = null
                },
                onDismiss = { picker = null },
            )
        }

        Picker.LANGUAGE -> {
            ChoiceDialog(
                title = stringResource(R.string.language_title),
                options = (listOf("") + AppLanguage.SUPPORTED).map { it to stringResource(languageLabel(it)) },
                selected = language,
                onSelect = {
                    actions.onLanguage(it)
                    picker = null
                },
                onDismiss = { picker = null },
            )
        }

        Picker.SORT -> {
            ChoiceDialog(
                title = stringResource(R.string.sort_title),
                options = SortMode.entries.map { it to stringResource(sortLabel(it)) },
                selected = settings.sortMode,
                onSelect = {
                    actions.onSortMode(it)
                    picker = null
                },
                onDismiss = { picker = null },
            )
        }

        null -> {}
    }
}

private fun sortLabel(mode: SortMode): Int =
    when (mode) {
        SortMode.ALPHABETICAL -> R.string.sort_alphabetical
        SortMode.MANUAL -> R.string.sort_manual
        SortMode.NEWEST -> R.string.sort_newest
        SortMode.OLDEST -> R.string.sort_oldest
    }

private fun languageLabel(tag: String): Int =
    when (tag) {
        "en" -> R.string.language_en
        "es" -> R.string.language_es
        else -> R.string.language_system
    }

private fun themeLabel(mode: ThemeMode): Int =
    when (mode) {
        ThemeMode.SYSTEM -> R.string.theme_system
        ThemeMode.LIGHT -> R.string.theme_light
        ThemeMode.DARK -> R.string.theme_dark
    }

/** What sync is doing, first thing on the screen, with a button to sync now. */
@Composable
private fun SyncCard(
    sync: SyncIndicator,
    server: String?,
    actions: SettingsActions,
) {
    val (icon, text) = syncVisual(sync)
    val colors = MaterialTheme.colorScheme
    val problem = sync == SyncIndicator.PROBLEM
    val content = if (problem) colors.onErrorContainer else colors.onPrimaryContainer
    Row(
        Modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.extraLarge)
            .background(if (problem) colors.errorContainer else colors.primaryContainer)
            .clickable(onClick = actions.onSync)
            .padding(Space.Lg),
        horizontalArrangement = Arrangement.spacedBy(Space.Md),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconBadge(
            icon,
            tint = if (problem) colors.onError else colors.onPrimary,
            container = if (problem) colors.error else colors.primary,
            size = 52.dp,
        )
        Column(Modifier.weight(1f)) {
            Text(text, style = MaterialTheme.typography.titleMedium, color = content)
            Text(
                server ?: stringResource(R.string.sync_card_local),
                style = MaterialTheme.typography.bodySmall,
                color = content,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (server != null) {
            FilledIconButton(onClick = actions.onSyncNow, enabled = sync != SyncIndicator.SYNCING) {
                Icon(Icons.Filled.Sync, stringResource(R.string.sync_now))
            }
        }
    }
}

/** Light, dark or as the system, chosen in place. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun ThemeRow(
    mode: ThemeMode,
    onMode: (ThemeMode) -> Unit,
) {
    Column(Modifier.fillMaxWidth().segment().padding(Space.Lg), verticalArrangement = Arrangement.spacedBy(Space.Sm)) {
        Text(stringResource(R.string.theme_title), style = MaterialTheme.typography.bodyLarge)
        Row(
            Modifier.fillMaxWidth().selectableGroup(),
            horizontalArrangement = Arrangement.spacedBy(ButtonGroupDefaults.ConnectedSpaceBetween),
        ) {
            ThemeMode.entries.forEachIndexed { index, option ->
                ToggleButton(
                    checked = mode == option,
                    onCheckedChange = { onMode(option) },
                    modifier = Modifier.weight(1f).semantics { role = Role.RadioButton },
                    shapes =
                        when (index) {
                            0 -> ButtonGroupDefaults.connectedLeadingButtonShapes()
                            ThemeMode.entries.lastIndex -> ButtonGroupDefaults.connectedTrailingButtonShapes()
                            else -> ButtonGroupDefaults.connectedMiddleButtonShapes()
                        },
                    contentPadding = PaddingValues(horizontal = Space.Sm),
                ) { Text(stringResource(themeLabel(option)), maxLines = 1, overflow = TextOverflow.Ellipsis) }
            }
        }
    }
}

@Composable
private fun SecurityGroup(
    settings: Settings,
    actions: SettingsActions,
    open: (Picker) -> Unit,
) {
    SettingsGroup(stringResource(R.string.section_security)) {
        SettingsRow(
            Icons.Filled.Timer,
            stringResource(R.string.lock_timeout_title),
            subtitle = durationText(settings.lockTimeoutSeconds),
            onClick = { open(Picker.LOCK) },
        )
        SettingsRow(
            Icons.Filled.ContentPaste,
            stringResource(R.string.clipboard_title),
            subtitle = durationText(settings.clipboardClearSeconds),
            onClick = { open(Picker.CLIPBOARD) },
        )
        SettingsSwitchRow(
            Icons.Filled.VisibilityOff,
            stringResource(R.string.hide_codes_title),
            checked = settings.hideCodes,
            onCheckedChange = actions.onHideCodes,
            subtitle = stringResource(R.string.hide_codes_body),
        )
    }
}

@Composable
private fun SyncGroup(
    hasAccount: Boolean,
    actions: SettingsActions,
) {
    SettingsGroup(stringResource(R.string.section_sync)) {
        SettingsRow(
            Icons.Filled.Cloud,
            stringResource(R.string.sync_open),
            subtitle = stringResource(R.string.sync_open_body),
            onClick = actions.onSync,
        )
        SettingsRow(
            Icons.Filled.Devices,
            stringResource(R.string.sessions_title),
            subtitle = stringResource(R.string.sessions_body),
            onClick = actions.onSessions,
        )
        if (hasAccount) {
            SettingsRow(
                Icons.Filled.Key,
                stringResource(R.string.recovery_words),
                subtitle = stringResource(R.string.recovery_words_new),
                onClick = actions.onRecoveryKey,
            )
        }
        SettingsRow(Icons.Filled.ManageAccounts, stringResource(R.string.account_settings), onClick = actions.onAccount)
    }
}

@Composable
private fun AutofillGroup(
    enabled: Boolean,
    actions: SettingsActions,
) {
    SettingsGroup(stringResource(R.string.section_autofill)) {
        SettingsRow(
            Icons.Filled.Password,
            stringResource(R.string.autofill_enable),
            subtitle = stringResource(if (enabled) R.string.autofill_state_on else R.string.autofill_state_off),
            onClick = actions.onAutofillSettings,
        )
        SettingsRow(Icons.Filled.Link, stringResource(R.string.autofill_associations), onClick = actions.onAutofillAssociations)
    }
}

@Composable
private fun DiagnosticsGroup(actions: SettingsActions) {
    SettingsGroup(stringResource(R.string.section_diagnostics)) {
        SettingsRow(
            Icons.Filled.BugReport,
            stringResource(R.string.diagnostics_share),
            subtitle = stringResource(R.string.diagnostics_help),
            onClick = actions.onShareLog,
        )
        SettingsRow(Icons.Filled.Save, stringResource(R.string.diagnostics_save), onClick = actions.onSaveLog)
        SettingsRow(Icons.Filled.DeleteSweep, stringResource(R.string.diagnostics_clear), onClick = actions.onClearLog)
    }
}

@Composable
private fun AppearanceGroup(
    settings: Settings,
    language: String,
    actions: SettingsActions,
    open: (Picker) -> Unit,
) {
    SettingsGroup(stringResource(R.string.section_appearance)) {
        SettingsRow(
            Icons.Filled.Language,
            stringResource(R.string.language_title),
            subtitle = stringResource(languageLabel(language)),
            onClick = { open(Picker.LANGUAGE) },
        )
        ThemeRow(settings.themeMode, actions.onThemeMode)
        SettingsSwitchRow(
            Icons.Filled.Contrast,
            stringResource(R.string.amoled_title),
            checked = settings.amoled,
            onCheckedChange = actions.onAmoled,
            subtitle = stringResource(R.string.amoled_body),
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            SettingsSwitchRow(
                Icons.Filled.ColorLens,
                stringResource(R.string.dynamic_color_title),
                checked = settings.dynamicColor,
                onCheckedChange = actions.onDynamicColor,
                subtitle = stringResource(R.string.dynamic_color_body),
            )
        }
        SettingsRow(
            Icons.AutoMirrored.Filled.Sort,
            stringResource(R.string.sort_title),
            subtitle = stringResource(sortLabel(settings.sortMode)),
            onClick = { open(Picker.SORT) },
        )
        SettingsSwitchRow(
            Icons.Filled.GridView,
            stringResource(R.string.grid_title),
            checked = settings.gridLayout,
            onCheckedChange = actions.onGridLayout,
            subtitle = stringResource(R.string.grid_body),
        )
        SettingsSwitchRow(
            Icons.Filled.DensitySmall,
            stringResource(R.string.compact_title),
            checked = settings.compactCards,
            onCheckedChange = actions.onCompactCards,
            subtitle = stringResource(R.string.compact_body),
        )
    }
}

@Composable
private fun DataGroup(
    statusText: String?,
    actions: SettingsActions,
) {
    SettingsGroup(stringResource(R.string.section_backup)) {
        // First, next to what was just tapped: at the end it could be off the screen.
        if (statusText != null) {
            SettingsRow(Icons.Filled.AdminPanelSettings, statusText)
        }
        SettingsRow(
            Icons.Filled.FileDownload,
            stringResource(R.string.export_encrypted),
            subtitle = stringResource(R.string.export_encrypted_body),
            onClick = actions.onExportEncrypted,
        )
        SettingsRow(
            Icons.Filled.Warning,
            stringResource(R.string.export_plain),
            subtitle = stringResource(R.string.export_plain_body),
            onClick = actions.onExportPlain,
            danger = true,
        )
        SettingsRow(
            Icons.Filled.FileUpload,
            stringResource(R.string.import_file),
            subtitle = stringResource(R.string.import_file_body),
            onClick = actions.onImport,
        )
        SettingsRow(
            Icons.Filled.CopyAll,
            stringResource(R.string.duplicates),
            subtitle = stringResource(R.string.duplicates_body),
            onClick = actions.onDuplicates,
        )
        SettingsRow(Icons.Filled.Delete, stringResource(R.string.trash), onClick = actions.onTrash)
    }
}

private const val SOURCE_URL = "https://github.com/alforjadigital/UltimateOTP"

@Composable
private fun AboutGroup(
    version: String,
    server: ServerRelease?,
) {
    val browser = LocalUriHandler.current
    var credits by rememberSaveable { mutableStateOf(false) }
    if (credits) CreditsDialog { credits = false }
    SettingsGroup(stringResource(R.string.section_about)) {
        Row(
            Modifier.fillMaxWidth().segment().padding(Space.Lg),
            horizontalArrangement = Arrangement.spacedBy(Space.Lg),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            UotpLogo(size = 56.dp)
            Column {
                Text(stringResource(R.string.app_name), style = MaterialTheme.typography.titleLarge)
                Text(
                    stringResource(R.string.about_version, version),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        if (server != null) {
            SettingsRow(
                Icons.Filled.Dns,
                stringResource(R.string.about_server_title),
                subtitle =
                    when (server) {
                        ServerRelease.Asking -> stringResource(R.string.about_server_asking)
                        is ServerRelease.Known -> stringResource(R.string.about_version, server.version)
                        ServerRelease.Old -> stringResource(R.string.about_server_old)
                        ServerRelease.Unreachable -> stringResource(R.string.about_server_unreachable)
                    },
            )
        }
        SettingsRow(
            Icons.Filled.Gavel,
            stringResource(R.string.about_license_title),
            subtitle = stringResource(R.string.about_license_body),
        )
        SettingsRow(
            Icons.Filled.Code,
            stringResource(R.string.source_code),
            subtitle = SOURCE_URL.removePrefix("https://"),
            // A phone may have no browser: then there is nothing to open.
            onClick = { runCatching { browser.openUri(SOURCE_URL) } },
        )
        SettingsRow(
            Icons.Filled.Image,
            stringResource(R.string.about_icons_title),
            subtitle = stringResource(R.string.about_icons_body),
            onClick = { credits = true },
        )
    }
}

/** Where the brand logos come from, with the licence texts they ask for. */
@Composable
private fun CreditsDialog(onDismiss: () -> Unit) {
    val text = remember { IconPack.credits() }
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.close_menu)) } },
        title = { Text(stringResource(R.string.about_icons_title)) },
        text = {
            Text(text, style = MaterialTheme.typography.bodySmall, modifier = Modifier.verticalScroll(rememberScrollState()))
        },
    )
}
