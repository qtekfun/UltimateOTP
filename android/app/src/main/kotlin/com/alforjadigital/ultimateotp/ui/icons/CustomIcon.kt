// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui.icons

import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.ImageDecoder
import android.graphics.Paint
import android.graphics.Rect
import android.net.Uri
import android.os.Build
import android.util.Base64
import androidx.annotation.RequiresApi
import androidx.core.graphics.createBitmap
import java.io.ByteArrayOutputStream
import java.io.IOException

/**
 * An icon chosen by the user from an image: a small square WebP kept inside the entry's `icon` field
 * (crypto-format.md §6.1), so it is encrypted, synced and exported with the entry and never fetched.
 */
object CustomIcon {
    const val PREFIX = "img:"

    /** Pixels per side. */
    const val SIDE = 128

    /** The whole vault goes to the server in one request at times: icons must stay small. */
    const val MAX_BYTES = 6 * 1024
    private const val MAX_SIDE_READ = 512
    private const val QUALITY_START = 90
    private const val QUALITY_STEP = 20
    private const val QUALITY_MIN = 10

    fun isCustom(icon: String?): Boolean = icon != null && icon.startsWith(PREFIX)

    /** The `icon` value for the image at [uri], or null when it is not a readable image. */
    fun read(
        resolver: ContentResolver,
        uri: Uri,
    ): String? =
        try {
            decode(resolver, uri)?.let(::encode)
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }

    /** [source] cropped to its centre square, scaled and compressed; null if it cannot be made small enough. */
    fun encode(source: Bitmap): String? {
        val side = minOf(source.width, source.height)
        val left = (source.width - side) / 2
        val top = (source.height - side) / 2
        val icon = createBitmap(SIDE, SIDE)
        Canvas(icon).drawBitmap(
            source,
            Rect(left, top, left + side, top + side),
            Rect(0, 0, SIDE, SIDE),
            Paint(Paint.FILTER_BITMAP_FLAG or Paint.ANTI_ALIAS_FLAG),
        )
        for (quality in QUALITY_START downTo QUALITY_MIN step QUALITY_STEP) {
            val out = ByteArrayOutputStream()
            if (icon.compress(webp(), quality, out) && out.size() in 1..MAX_BYTES) {
                return PREFIX + Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
            }
        }
        return null
    }

    /** The picture of an `icon` value; null when it is a key, damaged or larger than an icon can be. */
    fun bitmap(icon: String?): Bitmap? =
        icon?.takeIf(::isCustom)?.let(::bytes)?.let { bytes ->
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
            val fits = bounds.outWidth in 1..MAX_SIDE_READ && bounds.outHeight in 1..MAX_SIDE_READ
            if (fits) BitmapFactory.decodeByteArray(bytes, 0, bytes.size) else null
        }

    private fun bytes(icon: String): ByteArray? =
        try {
            Base64.decode(icon.substring(PREFIX.length), Base64.NO_WRAP)
        } catch (_: IllegalArgumentException) {
            null
        }

    /** Never decodes a large photo at full size. */
    private fun decode(
        resolver: ContentResolver,
        uri: Uri,
    ): Bitmap? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) decodeUpright(resolver, uri) else decodeOld(resolver, uri)

    /** Also turns photos the right way up. */
    @RequiresApi(Build.VERSION_CODES.P)
    private fun decodeUpright(
        resolver: ContentResolver,
        uri: Uri,
    ): Bitmap =
        ImageDecoder.decodeBitmap(ImageDecoder.createSource(resolver, uri)) { decoder, info, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            decoder.setTargetSampleSize(sampleSize(info.size.width, info.size.height))
        }

    private fun decodeOld(
        resolver: ContentResolver,
        uri: Uri,
    ): Bitmap? {
        val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, options) }
        if (options.outWidth <= 0 || options.outHeight <= 0) return null
        options.inSampleSize = sampleSize(options.outWidth, options.outHeight)
        options.inJustDecodeBounds = false
        return resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, options) }
    }

    private fun sampleSize(
        width: Int,
        height: Int,
    ): Int {
        var sample = 1
        while (minOf(width, height) / (sample * 2) >= SIDE * 2) sample *= 2
        return sample
    }

    @Suppress("DEPRECATION") // WEBP is the only name before Android 11.
    private fun webp(): Bitmap.CompressFormat =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) Bitmap.CompressFormat.WEBP_LOSSY else Bitmap.CompressFormat.WEBP
}
