// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui.icons

import android.app.Application
import android.graphics.Bitmap
import android.graphics.Color
import android.net.Uri
import android.util.Base64
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File
import kotlin.random.Random

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], application = Application::class)
class CustomIconTest {
    private val context = ApplicationProvider.getApplicationContext<Application>()

    private fun file(bytes: ByteArray): Uri =
        Uri.fromFile(File.createTempFile("icon", ".png", context.cacheDir).apply { writeBytes(bytes) })

    private fun png(bitmap: Bitmap): Uri {
        val out = java.io.ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        return file(out.toByteArray())
    }

    @Test
    fun `an image becomes a small square made of its centre`() {
        // Red sides, blue centre: only the centre square stays.
        val wide = Bitmap.createBitmap(1200, 400, Bitmap.Config.ARGB_8888)
        for (x in 0 until 1200) for (y in 0 until 400) wide.setPixel(x, y, if (x in 400 until 800) Color.BLUE else Color.RED)
        val icon = CustomIcon.read(context.contentResolver, png(wide))
        val back = checkNotNull(CustomIcon.bitmap(icon))
        assertEquals(CustomIcon.SIDE, back.width)
        assertEquals(CustomIcon.SIDE, back.height)
        for (x in listOf(4, 64, 123)) {
            val c = back.getPixel(x, 64)
            assertTrue("pixel $x is blue", Color.blue(c) > 200 && Color.red(c) < 60)
        }
    }

    @Test
    fun `even noise stays under the size limit`() {
        val random = Random(1)
        val noise = Bitmap.createBitmap(300, 300, Bitmap.Config.ARGB_8888)
        for (x in 0 until 300) for (y in 0 until 300) noise.setPixel(x, y, random.nextInt() or Color.BLACK)
        val icon = CustomIcon.encode(noise)
        if (icon != null) {
            assertTrue(Base64.decode(icon.removePrefix(CustomIcon.PREFIX), Base64.NO_WRAP).size <= CustomIcon.MAX_BYTES)
            assertNotNull(CustomIcon.bitmap(icon))
        }
    }

    @Test
    fun `what is not an image is refused`() {
        assertNull(CustomIcon.read(context.contentResolver, file("not an image".toByteArray())))
        assertNull(CustomIcon.read(context.contentResolver, Uri.fromFile(File(context.cacheDir, "missing.png"))))
    }

    @Test
    fun `keys, damaged values and oversized images draw nothing`() {
        assertNull(CustomIcon.bitmap(null))
        assertNull(CustomIcon.bitmap("github"))
        assertNull(CustomIcon.bitmap("img:%%%"))
        assertNull(CustomIcon.bitmap("img:" + Base64.encodeToString("nope".toByteArray(), Base64.NO_WRAP)))
        val out = java.io.ByteArrayOutputStream()
        Bitmap.createBitmap(4000, 4000, Bitmap.Config.ARGB_8888).compress(Bitmap.CompressFormat.PNG, 100, out)
        assertNull(CustomIcon.bitmap("img:" + Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)))
    }

    @Test
    fun `logos are found by part of their name`() {
        assertTrue(IssuerIcons.search("").size > 100)
        assertEquals(
            listOf("GitHub", "GitLab"),
            IssuerIcons.search("git").map { it.second }.filter { it.startsWith("Git") && it.length == 6 },
        )
        assertEquals("github", IssuerIcons.search("Git Hub").single().first)
        assertTrue(IssuerIcons.search("no such brand").isEmpty())
    }
}
