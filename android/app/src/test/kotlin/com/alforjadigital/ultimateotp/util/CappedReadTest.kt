// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.util

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CappedReadTest {
    @Test
    fun `a file up to the limit is read whole and a bigger one is refused`() {
        val data = ByteArray(20_000) { it.toByte() }
        assertArrayEquals(data, data.inputStream().readAtMost(20_000))
        assertNull(data.inputStream().readAtMost(19_999))
        assertArrayEquals(ByteArray(0), ByteArray(0).inputStream().readAtMost(0))
    }
}
