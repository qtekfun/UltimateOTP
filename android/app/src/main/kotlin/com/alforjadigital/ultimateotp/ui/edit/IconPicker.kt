// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui.edit

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.alforjadigital.ultimateotp.R
import com.alforjadigital.ultimateotp.ui.components.IssuerAvatar
import com.alforjadigital.ultimateotp.ui.components.SegmentedColumn
import com.alforjadigital.ultimateotp.ui.components.SettingsRow
import com.alforjadigital.ultimateotp.ui.icons.IssuerIcons
import com.alforjadigital.ultimateotp.ui.theme.Space

/** Where the icon of an entry comes from: an image of the phone, a bundled logo, or the issuer's name. */
@Composable
fun IconPickerContent(
    onImage: () -> Unit,
    onAutomatic: () -> Unit,
    onLogo: (String) -> Unit,
) {
    var query by rememberSaveable { mutableStateOf("") }
    val logos = remember(query) { IssuerIcons.search(query) }
    Column(
        Modifier.fillMaxWidth().padding(horizontal = Space.Gutter).padding(bottom = Space.Lg),
        verticalArrangement = Arrangement.spacedBy(Space.Md),
    ) {
        Text(stringResource(R.string.icon_title), style = MaterialTheme.typography.titleLarge)
        SegmentedColumn {
            SettingsRow(Icons.Filled.Image, stringResource(R.string.icon_image), onClick = onImage)
            SettingsRow(
                Icons.Filled.AutoAwesome,
                stringResource(R.string.icon_automatic),
                subtitle = stringResource(R.string.icon_automatic_body),
                onClick = onAutomatic,
            )
        }
        OutlinedTextField(
            query,
            { query = it },
            label = { Text(stringResource(R.string.icon_search)) },
            leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
            singleLine = true,
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
            shape = MaterialTheme.shapes.medium,
            modifier = Modifier.fillMaxWidth(),
        )
        LazyVerticalGrid(
            columns = GridCells.Adaptive(76.dp),
            modifier = Modifier.fillMaxWidth().heightIn(max = 320.dp),
            horizontalArrangement = Arrangement.spacedBy(Space.Sm),
            verticalArrangement = Arrangement.spacedBy(Space.Sm),
        ) {
            items(logos, key = { it.first }) { (key, title) ->
                Column(
                    Modifier
                        .clip(MaterialTheme.shapes.medium)
                        .clickable(role = Role.Button) { onLogo(key) }
                        .padding(vertical = Space.Sm),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(Space.Xs),
                ) {
                    IssuerAvatar(title, "", iconKey = key, size = 44.dp)
                    Text(
                        title,
                        style = MaterialTheme.typography.labelSmall,
                        textAlign = TextAlign.Center,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
        if (logos.isEmpty()) {
            Text(
                stringResource(R.string.icon_none),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
