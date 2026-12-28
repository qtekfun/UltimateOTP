// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.MaterialShapes
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.unit.dp

private val OUTER = 24.dp
private val INNER = 4.dp

/** The gap between the rows of one block. */
val SegmentGap = 2.dp

/** The corners of row [index] of a block of [count]: round at the ends of the block, almost square inside. */
fun segmentShape(
    index: Int,
    count: Int,
): RoundedCornerShape {
    val top = if (index == 0) OUTER else INNER
    val bottom = if (index == count - 1) OUTER else INNER
    return RoundedCornerShape(topStart = top, topEnd = top, bottomStart = bottom, bottomEnd = bottom)
}

/** Rows that read as one block: rounded as a whole, a thin gap between them. Its rows use [segment]. */
@Composable
fun SegmentedColumn(
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(
        modifier.fillMaxWidth().clip(RoundedCornerShape(OUTER)),
        verticalArrangement = Arrangement.spacedBy(SegmentGap),
        content = content,
    )
}

/** The surface of one row of a [SegmentedColumn]. */
@Composable
fun Modifier.segment(): Modifier = clip(RoundedCornerShape(INNER)).background(MaterialTheme.colorScheme.surfaceContainer)

/** The big shape behind a logo or an illustration. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun heroShape(): Shape = MaterialShapes.Cookie12Sided.toShape()

/** The shape of icon badges and of the "copied" mark. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun badgeShape(): Shape = MaterialShapes.Cookie9Sided.toShape()

/** A shape for the avatar of [name], always the same for the same name. Only full ones: a logo must fit inside. */
@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun avatarShape(name: String): Shape {
    val shapes =
        listOf(
            MaterialShapes.Cookie9Sided,
            MaterialShapes.Cookie6Sided,
            MaterialShapes.Cookie12Sided,
            MaterialShapes.Cookie7Sided,
            MaterialShapes.Sunny,
            MaterialShapes.Cookie4Sided,
        )
    return shapes[name.lowercase().hashCode().mod(shapes.size)].toShape()
}
