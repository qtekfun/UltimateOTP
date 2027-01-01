// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui.icons

import androidx.collection.LruCache
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Turns the drawings of [IconPack] into vectors (the format is in docs/icons.md). */
object IconVector {
    private const val KEPT = 200
    private const val MONO_BOX = 24f
    private const val COLOUR_BOX = 96f
    private const val RGB_DIGITS = 6
    private const val OPAQUE = "ff"
    private const val HEX = 16
    private const val LINEAR_NUMBERS = 4
    private const val RADIAL_NUMBERS = 3
    private val cache = LruCache<String, ImageVector>(KEPT)

    /** The vector of [icon] if it was drawn lately. */
    fun ready(icon: PackIcon): ImageVector? = cache[icon.key]

    fun of(icon: PackIcon): ImageVector = cache[icon.key] ?: build(icon).also { cache.put(icon.key, it) }

    private fun build(icon: PackIcon): ImageVector {
        val drawing = IconPack.drawing(icon)
        val box = if (icon.colour) COLOUR_BOX else MONO_BOX
        val builder = ImageVector.Builder(icon.key, MONO_BOX.dp, MONO_BOX.dp, box, box)
        if (icon.colour) {
            drawing.split(';').forEach { builder.add(it) }
        } else {
            builder.addPath(addPathNodes(drawing), fill = SolidColor(Color.Black))
        }
        return builder.build()
    }

    /** `paint:rule:path`. The rule is `n` or `e` for a fill, or the width, cap and join of a line. */
    private fun ImageVector.Builder.add(text: String) {
        val (paint, rule, data) = text.split(':', limit = 3)
        val nodes = addPathNodes(data)
        when (rule) {
            "n" -> {
                addPath(nodes, fill = brush(paint))
            }

            "e" -> {
                addPath(nodes, pathFillType = PathFillType.EvenOdd, fill = brush(paint))
            }

            else -> {
                addPath(
                    nodes,
                    stroke = brush(paint),
                    strokeLineWidth = rule.dropLast(2).toFloat(),
                    strokeLineCap =
                        when (rule[rule.length - 2]) {
                            'r' -> StrokeCap.Round
                            's' -> StrokeCap.Square
                            else -> StrokeCap.Butt
                        },
                    strokeLineJoin =
                        when (rule.last()) {
                            'r' -> StrokeJoin.Round
                            'b' -> StrokeJoin.Bevel
                            else -> StrokeJoin.Miter
                        },
                )
            }
        }
    }

    /** `rrggbb[aa]`, or `l,x1,y1,x2,y2,` or `r,cx,cy,r,` and then `offset,colour` pairs. */
    @Suppress("SpreadOperator") // Compose only takes the stops as varargs, and there are a few.
    private fun brush(paint: String): Brush {
        val fields = paint.split(',')
        if (fields.size == 1) return SolidColor(colour(paint))
        val linear = fields[0] == "l"
        val count = if (linear) LINEAR_NUMBERS else RADIAL_NUMBERS
        val at = fields.subList(1, count + 1).map { it.toFloat() }
        val stops = fields.drop(count + 1).chunked(2) { (offset, colour) -> offset.toFloat() to colour(colour) }.toTypedArray()
        return if (linear) {
            Brush.linearGradient(*stops, start = Offset(at[0], at[1]), end = Offset(at[2], at.last()))
        } else {
            Brush.radialGradient(*stops, center = Offset(at[0], at[1]), radius = at[2])
        }
    }

    private fun colour(text: String): Color {
        val alpha = text.drop(RGB_DIGITS).ifEmpty { OPAQUE }
        return Color((alpha + text.take(RGB_DIGITS)).toLong(HEX))
    }
}

/** The vector of [icon]; null for the moment it takes to read it the first time. */
@Composable
fun rememberIconVector(icon: PackIcon): ImageVector? {
    val vector by produceState(IconVector.ready(icon), icon) {
        value = IconVector.ready(icon) ?: withContext(Dispatchers.Default) { IconVector.of(icon) }
    }
    return vector
}
