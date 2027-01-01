// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.features

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.alforjadigital.ultimateotp.R
import com.alforjadigital.ultimateotp.auth.AuthGate
import com.alforjadigital.ultimateotp.core.sync.model.DuplicateGroup
import com.alforjadigital.ultimateotp.core.sync.model.Duplicates
import com.alforjadigital.ultimateotp.core.sync.model.VaultItem
import com.alforjadigital.ultimateotp.core.vault.VaultRepository
import com.alforjadigital.ultimateotp.ui.components.Callout
import com.alforjadigital.ultimateotp.ui.components.CalloutKind
import com.alforjadigital.ultimateotp.ui.components.FlowScaffold
import com.alforjadigital.ultimateotp.ui.components.IssuerAvatar
import com.alforjadigital.ultimateotp.ui.theme.Space
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

/** Entries that make the same codes: identical ones are cleaned together, the others one choice at a time. */
@HiltViewModel
class DuplicatesViewModel
    @Inject
    constructor(
        private val vault: VaultRepository,
        private val gate: AuthGate,
    ) : ViewModel() {
        /** Null until the entries are read. */
        val groups: StateFlow<List<DuplicateGroup>?> =
            vault.items.map { Duplicates.find(it) }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_MS), null)

        fun cleanIdentical() = viewModelScope.launch { gate.delete(vault.asksToUnlock) { vault.trashIdenticalCopies() } }

        /** If an entry changed meanwhile nothing is done, and the list already shows the change. */
        fun keep(
            group: DuplicateGroup,
            kept: VaultItem,
        ) = viewModelScope.launch {
            gate.delete(vault.asksToUnlock) { vault.keepOnly(kept, group.variants.flatten().filter { it.id != kept.id }) }
        }

        private companion object {
            const val STOP_MS = 5_000L
        }
    }

@Composable
fun DuplicatesScreen(
    onBack: () -> Unit,
    model: DuplicatesViewModel = hiltViewModel(),
) {
    val groups by model.groups.collectAsState()
    DuplicatesContent(groups, onBack, onClean = { model.cleanIdentical() }, onKeep = { group, item -> model.keep(group, item) })
}

@Composable
fun DuplicatesContent(
    groups: List<DuplicateGroup>?,
    onBack: () -> Unit,
    onClean: () -> Unit,
    onKeep: (DuplicateGroup, VaultItem) -> Unit,
) {
    FlowScaffold(title = stringResource(R.string.duplicates), onBack = onBack) {
        if (groups == null) return@FlowScaffold
        if (groups.isEmpty()) {
            Callout(stringResource(R.string.duplicates_none), kind = CalloutKind.SUCCESS)
            return@FlowScaffold
        }
        Callout(stringResource(R.string.duplicates_help))
        val repeated = groups.flatMap { it.variants }.filter { it.size > 1 }
        if (repeated.isNotEmpty()) Identical(repeated, onClean)
        val different = groups.filter { it.needsChoice }
        if (different.isNotEmpty()) {
            Heading(stringResource(R.string.duplicates_different))
            for (group in different) Choice(group) { onKeep(group, it) }
        }
    }
}

@Composable
private fun Heading(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
}

/** Copies with the same data: one button leaves one of each. */
@Composable
private fun Identical(
    repeated: List<List<VaultItem>>,
    onClean: () -> Unit,
) {
    Heading(stringResource(R.string.duplicates_identical))
    Surface(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.large, color = MaterialTheme.colorScheme.surfaceContainer) {
        Column(Modifier.padding(Space.Md), verticalArrangement = Arrangement.spacedBy(Space.Md)) {
            for (copies in repeated) {
                Entry(copies.first(), listOf(pluralStringResource(R.plurals.duplicates_times, copies.size, copies.size)))
            }
        }
    }
    val extra = repeated.sumOf { it.size - 1 }
    Button(onClick = onClean, modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
        Text(pluralStringResource(R.plurals.duplicates_clean, extra, extra))
    }
}

/** The same code with different data: shows what differs, and the user says which one stays. */
@Composable
private fun Choice(
    group: DuplicateGroup,
    onKeep: (VaultItem) -> Unit,
) {
    val options = group.variants.map { it.first() }
    Surface(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.large, color = MaterialTheme.colorScheme.surfaceContainer) {
        Column(Modifier.padding(Space.Md), verticalArrangement = Arrangement.spacedBy(Space.Md)) {
            options.forEachIndexed { index, item ->
                if (index > 0) HorizontalDivider()
                Entry(item, differences(item, options))
                FilledTonalButton(onClick = { onKeep(item) }, modifier = Modifier.align(Alignment.End).heightIn(min = 48.dp)) {
                    Text(stringResource(R.string.duplicates_keep))
                }
            }
        }
    }
}

@Composable
private fun Entry(
    item: VaultItem,
    details: List<String>,
) {
    Row(horizontalArrangement = Arrangement.spacedBy(Space.Md)) {
        IssuerAvatar(item.otp.issuer, item.otp.label, iconKey = item.icon, size = 40.dp)
        Column(Modifier.weight(1f)) {
            Text(
                listOf(item.otp.issuer, item.otp.label).filter { it.isNotBlank() }.joinToString(" · "),
                style = MaterialTheme.typography.titleMedium,
            )
            for (line in details) {
                Text(line, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

/** A line for each thing of [item] that is not the same in all [options]; the names are always on screen. */
@Composable
private fun differences(
    item: VaultItem,
    options: List<VaultItem>,
): List<String> {
    fun differ(value: (VaultItem) -> Any?) = options.distinctBy(value).size > 1
    val empty = stringResource(R.string.duplicates_empty)
    return buildList {
        if (differ { it.notes }) add(line(R.string.notes, item.notes.ifBlank { empty }))
        if (differ { it.otp.tags }) {
            add(
                line(
                    R.string.menu_tags,
                    item.otp.tags
                        .joinToString()
                        .ifBlank { empty },
                ),
            )
        }
        if (differ { it.favorite }) add(line(R.string.pinned, stringResource(if (item.favorite) R.string.yes else R.string.no)))
        if (differ { it.icon }) {
            add(line(R.string.icon_title, stringResource(if (item.icon == null) R.string.icon_automatic else R.string.duplicates_icon_own)))
        }
        if (differ { it.autofill }) add(line(R.string.section_autofill, item.autofill.joinToString().ifBlank { empty }))
        if (differ { it.otp.counter }) add(line(R.string.duplicates_counter, item.otp.counter.toString()))
        if (options.any { !Duplicates.sameOtherData(it, item) }) add(stringResource(R.string.duplicates_other_data))
    }
}

@Composable
private fun line(
    label: Int,
    value: String,
): String = stringResource(R.string.duplicates_line, stringResource(label), value)
