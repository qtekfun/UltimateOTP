// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.util

import java.io.ByteArrayOutputStream
import java.io.InputStream

/** No export of a vault comes near it; a bigger file is refused before it fills the memory. */
const val MAX_IMPORT_BYTES = 32 * 1024 * 1024

/** The whole stream, or null if it holds more than [max] bytes. */
fun InputStream.readAtMost(max: Int = MAX_IMPORT_BYTES): ByteArray? {
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
    var read = read(buffer)
    while (read >= 0 && out.size() + read <= max) {
        out.write(buffer, 0, read)
        read = read(buffer)
    }
    return if (read < 0) out.toByteArray() else null
}
