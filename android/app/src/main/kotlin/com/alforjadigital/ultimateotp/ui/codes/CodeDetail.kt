// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui.codes

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.FilledTonalIconToggleButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.alforjadigital.ultimateotp.R
import com.alforjadigital.ultimateotp.core.otp.OtpType
import com.alforjadigital.ultimateotp.core.sync.model.VaultItem
import com.alforjadigital.ultimateotp.ui.components.CountdownRing
import com.alforjadigital.ultimateotp.ui.components.IssuerAvatar
import com.alforjadigital.ultimateotp.ui.theme.CodeStyles
import com.alforjadigital.ultimateotp.ui.theme.ContentMaxWidth
import com.alforjadigital.ultimateotp.ui.theme.Space

/** One account large, with its actions: a screen on a phone, the second pane when unfolded ([pinInRow]). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CodeDetail(
    item: VaultItem,
    now: Long,
    copied: Boolean,
    on: CodesActions,
    modifier: Modifier = Modifier,
    pinInRow: Boolean = true,
) {
    val otp = item.otp
    val view = codeView(item, now)
    Column(
        modifier.verticalScroll(rememberScrollState()).padding(Space.Xl),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(
            Modifier.widthIn(max = ContentMaxWidth).fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(Space.Lg),
        ) {
            IssuerAvatar(otp.issuer, otp.label, iconKey = item.icon, size = 96.dp)
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(otp.issuer.ifEmpty { otp.label }, style = MaterialTheme.typography.headlineMedium, textAlign = TextAlign.Center)
                if (otp.issuer.isNotEmpty()) {
                    Text(otp.label, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Column(
                Modifier
                    .fillMaxWidth()
                    .clip(MaterialTheme.shapes.extraLarge)
                    .background(if (copied) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainer)
                    .padding(Space.Xl),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(Space.Lg),
            ) {
                BasicText(
                    formatCode(view.code),
                    style =
                        CodeStyles.Hero.copy(
                            color = if (copied) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurface,
                        ),
                    maxLines = 1,
                    // Eight digits, or a large font: the code shrinks to fit, it is never cut.
                    autoSize = TextAutoSize.StepBased(minFontSize = 20.sp, maxFontSize = CodeStyles.Hero.fontSize),
                )
                if (otp.type != OtpType.HOTP) {
                    CountdownRing(view.remainingMillis, otp.period, size = 80.dp)
                    Text(
                        if (view.next != null) stringResource(R.string.next_preview, formatCode(view.next)) else "",
                        style = CodeStyles.Small,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.Sm)) {
                Button(onClick = { on.onCopy(item, view.code) }, modifier = Modifier.weight(1f).heightIn(min = 56.dp)) {
                    Icon(if (copied) Icons.Filled.Check else Icons.Filled.ContentCopy, contentDescription = null)
                    Text(
                        stringResource(if (copied) R.string.copied else R.string.copy_code),
                        modifier = Modifier.padding(start = Space.Sm),
                    )
                }
                if (otp.type == OtpType.HOTP) {
                    ActionButton(Icons.Filled.Refresh, stringResource(R.string.next_code)) { on.onNext(item) }
                }
                if (pinInRow) PinButton(item, on, Modifier.size(56.dp))
                ActionButton(Icons.Filled.Edit, stringResource(R.string.menu_edit)) { on.onEdit(item.id) }
                FilledTonalIconButton(
                    onClick = { on.onDeleteDialog(item.id) },
                    modifier = Modifier.size(56.dp),
                    shape = MaterialTheme.shapes.medium,
                    colors =
                        IconButtonDefaults.filledTonalIconButtonColors(
                            containerColor = MaterialTheme.colorScheme.errorContainer,
                            contentColor = MaterialTheme.colorScheme.onErrorContainer,
                        ),
                ) { Icon(Icons.Filled.Delete, stringResource(R.string.delete)) }
            }
            if (otp.tags.isNotEmpty()) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(Space.Sm), verticalArrangement = Arrangement.spacedBy(Space.Sm)) {
                    otp.tags.forEach { AssistChip(onClick = { on.onTag(it) }, label = { Text(it) }) }
                }
            }
            if (item.notes.isNotBlank()) {
                Text(item.notes, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun ActionButton(
    icon: ImageVector,
    text: String,
    onClick: () -> Unit,
) {
    FilledTonalIconButton(onClick = onClick, modifier = Modifier.size(56.dp), shape = MaterialTheme.shapes.medium) { Icon(icon, text) }
}

/** Pins or unpins [item]; filled while it is pinned. */
@Composable
fun PinButton(
    item: VaultItem,
    on: CodesActions,
    modifier: Modifier = Modifier,
) {
    FilledTonalIconToggleButton(checked = item.favorite, onCheckedChange = { on.onTogglePin(item) }, modifier = modifier) {
        Icon(Icons.Filled.PushPin, stringResource(if (item.favorite) R.string.menu_unpin else R.string.menu_pin))
    }
}
