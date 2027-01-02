// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui.codes

import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.alforjadigital.ultimateotp.R
import com.alforjadigital.ultimateotp.core.otp.OtpGenerator
import com.alforjadigital.ultimateotp.core.otp.OtpType
import com.alforjadigital.ultimateotp.core.sync.model.VaultItem
import com.alforjadigital.ultimateotp.ui.components.CountdownRing
import com.alforjadigital.ultimateotp.ui.components.IssuerAvatar
import com.alforjadigital.ultimateotp.ui.components.badgeShape
import com.alforjadigital.ultimateotp.ui.theme.CodeStyles
import com.alforjadigital.ultimateotp.ui.theme.Space

private const val MILLIS = 1_000L
private const val DENSE_FROM = 6
private const val LARGE_FONT = 1.5f

/** How a card is drawn: a row of the list or a tile of the grid, normal or small (setting "compact cards"). */
enum class CardSize(
    val padding: Dp,
    val avatar: Dp,
    val ring: Dp,
) {
    ROW(Space.Lg, 48.dp, 44.dp),
    SMALL_ROW(Space.Sm, 36.dp, 32.dp),
    TILE(Space.Md, 40.dp, 36.dp),
    SMALL_TILE(Space.Sm, 28.dp, 28.dp),
    ;

    val small get() = this == SMALL_ROW || this == SMALL_TILE
}

/** The code of [item] at [now] and when it changes; HOTP never expires on its own. */
data class CodeView(
    val code: String,
    val next: String?,
    val remainingMillis: Long,
    val showNext: Boolean,
)

fun codeView(
    item: VaultItem,
    now: Long,
): CodeView {
    val otp = item.otp
    val code = OtpGenerator.code(otp, now)
    if (otp.type == OtpType.HOTP) return CodeView(code, null, 0, false)
    val remaining = OtpGenerator.millisUntilNextStep(now, otp.period)
    // The next code is always shown (owner's request); it only exists for codes with a period.
    return CodeView(code, OtpGenerator.code(otp, now + otp.period * MILLIS), remaining, true)
}

/**
 * One account: its logo, issuer and account name, the code in groups, a countdown ring (or a next
 * button for HOTP) and, in the last seconds, a faded preview of the next code.
 * Tap copies, long press opens the menu. [shape]: its place in a block of rows. [clearsAfter]: when the
 * clipboard is cleared, said while [copied].
 */
@OptIn(ExperimentalFoundationApi::class, ExperimentalLayoutApi::class)
@Composable
fun CodeCard(
    item: VaultItem,
    now: Long,
    size: CardSize,
    selected: Boolean,
    copied: Boolean,
    onCopy: (String) -> Unit,
    onMenu: () -> Unit,
    onNext: () -> Unit,
    modifier: Modifier = Modifier,
    hidden: Boolean = false,
    shape: Shape = MaterialTheme.shapes.large,
    clearsAfter: String = "",
    dragHandle: Modifier = Modifier,
) {
    val otp = item.otp
    val view = remember(item, now / MILLIS) { codeView(item, now) }
    val title = otp.issuer.ifEmpty { otp.label }
    val subtitle = if (otp.issuer.isNotEmpty()) otp.label else ""
    val copyLabel = stringResource(R.string.copy_code)
    val menuLabel = stringResource(R.string.more_actions)
    val spokenCode = view.code.toList().joinToString(" ")
    val seconds = ((view.remainingMillis + MILLIS - 1) / MILLIS).toInt()
    val description =
        when {
            hidden -> stringResource(R.string.card_description_hidden, title, subtitle)
            otp.type == OtpType.HOTP -> stringResource(R.string.card_description_hotp, title, subtitle, spokenCode)
            else -> pluralStringResource(R.plurals.card_description, seconds, title, subtitle, spokenCode, seconds)
        }
    val container by animateColorAsState(
        when {
            copied -> MaterialTheme.colorScheme.primaryContainer
            selected -> MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.55f)
            else -> MaterialTheme.colorScheme.surfaceContainer
        },
        label = "card colour",
    )
    Surface(
        modifier =
            modifier
                .clip(shape)
                .combinedClickable(
                    onClickLabel = copyLabel,
                    onLongClickLabel = menuLabel,
                    onClick = { onCopy(view.code) },
                    onLongClick = onMenu,
                ).semantics(mergeDescendants = true) { contentDescription = description },
        shape = shape,
        color = container,
        border = if (selected && !copied) BorderStroke(1.5.dp, MaterialTheme.colorScheme.secondary) else null,
    ) {
        val sub =
            when {
                !copied -> subtitle
                clearsAfter.isEmpty() -> stringResource(R.string.copied)
                else -> stringResource(R.string.copied_clears, clearsAfter)
            }
        val codeText = if (hidden) formatCode("0".repeat(view.code.length)).replace('0', '\u2022') else formatCode(view.code)
        val codeColor = if (copied) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurface
        val trailing: @Composable () -> Unit = {
            if (otp.type == OtpType.HOTP) {
                FilledTonalIconButton(onClick = onNext, modifier = if (size.small) Modifier.size(size.avatar) else Modifier) {
                    Icon(Icons.Filled.Refresh, stringResource(R.string.next_code))
                }
            } else {
                Box(Modifier.clearAndSetSemantics {}) {
                    CountdownRing(view.remainingMillis, otp.period, size = size.ring)
                }
            }
        }
        val titleBlock: @Composable (Modifier) -> Unit = { m ->
            Column(m, verticalArrangement = Arrangement.spacedBy(if (size.small) 0.dp else 2.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.Xs)) {
                    if (item.favorite) {
                        Icon(
                            Icons.Filled.PushPin,
                            contentDescription = stringResource(R.string.pinned),
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(14.dp),
                        )
                    }
                    Text(
                        title,
                        style = if (size.small) MaterialTheme.typography.titleSmall else MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                if (sub.isNotEmpty()) {
                    Text(
                        sub,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (copied) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.semantics { if (copied) liveRegion = LiveRegionMode.Polite },
                    )
                }
            }
        }
        val codeRow: @Composable () -> Unit = {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(if (size.small) Space.Sm else Space.Md),
                itemVerticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    codeText,
                    style =
                        when {
                            size == CardSize.ROW -> CodeStyles.Large
                            size.small || view.code.length > DENSE_FROM -> CodeStyles.Dense
                            else -> CodeStyles.Medium
                        },
                    color = codeColor,
                    maxLines = 1,
                    softWrap = false,
                )
                if (!hidden) {
                    NextPreview(
                        view,
                        if (copied) codeColor else MaterialTheme.colorScheme.onSurfaceVariant,
                        if (size.small) CodeStyles.Tiny else CodeStyles.Small,
                    )
                }
            }
        }
        val leading: @Composable () -> Unit = { Leading(copied, title, otp.label, item.icon, size.avatar, dragHandle) }
        when {
            // One line: who on the left, the code on the right. With large fonts it would not fit: then as a tile.
            size == CardSize.SMALL_ROW && LocalDensity.current.fontScale < LARGE_FONT -> {
                Row(
                    Modifier.padding(horizontal = Space.Md, vertical = size.padding),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(Space.Md),
                ) {
                    leading()
                    titleBlock(Modifier.weight(1f))
                    SmallCode(codeText, codeColor, view.takeUnless { hidden })
                    trailing()
                }
            }

            size == CardSize.ROW -> {
                Row(
                    Modifier.padding(size.padding),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(Space.Md),
                ) {
                    leading()
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        titleBlock(Modifier)
                        codeRow()
                    }
                    trailing()
                }
            }

            else -> {
                Column(
                    Modifier.padding(size.padding),
                    verticalArrangement = Arrangement.spacedBy(if (size.small) Space.Xs else Space.Sm),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(if (size.small) Space.Sm else Space.Md),
                    ) {
                        leading()
                        titleBlock(Modifier.weight(1f))
                    }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.Sm)) {
                        Box(Modifier.weight(1f)) { codeRow() }
                        trailing()
                    }
                }
            }
        }
    }
}

/** The code of a small row, with the next one under it. */
@Composable
private fun SmallCode(
    text: String,
    color: Color,
    view: CodeView?,
) {
    Column(horizontalAlignment = Alignment.End) {
        Text(text, style = CodeStyles.Dense, color = color, maxLines = 1, softWrap = false)
        if (view != null) NextPreview(view, color, CodeStyles.Tiny)
    }
}

@Composable
private fun NextPreview(
    view: CodeView,
    color: Color,
    style: TextStyle,
) {
    val alpha by animateFloatAsState(if (view.showNext) 1f else 0f, tween(300), label = "next preview")
    val next = view.next
    if (next != null || alpha > 0f) {
        Text(
            formatCode(next ?: view.code),
            style = style,
            softWrap = false,
            color = color,
            maxLines = 1,
            modifier = Modifier.alpha(alpha * 0.7f).clearAndSetSemantics {},
        )
    }
}

/** The logo, or a check in its place for a moment after the code was copied. */
@Composable
private fun Leading(
    copied: Boolean,
    issuer: String,
    label: String,
    iconKey: String?,
    size: Dp,
    modifier: Modifier,
) {
    Crossfade(copied, label = "avatar") { done ->
        if (done) {
            Box(
                modifier.size(size).clip(badgeShape()).background(MaterialTheme.colorScheme.primary),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    Icons.Filled.Check,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onPrimary,
                    modifier =
                        Modifier.size(size * 0.55f),
                )
            }
        } else {
            IssuerAvatar(issuer, label, modifier = modifier, iconKey = iconKey, size = size)
        }
    }
}
