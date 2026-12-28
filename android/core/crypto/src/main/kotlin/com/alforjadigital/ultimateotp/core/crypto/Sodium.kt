// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.crypto

/** Loads libsodium once (`sodium_init`); every entry point of this module calls [init]. */
object Sodium {
    fun init() = LibSodium.load()

    /** The version of libsodium that is running. */
    val version: String get() = LibSodium.version

    /** `randombytes_buf`. */
    fun random(size: Int): ByteArray = LibSodium.random(size)
}

/** Overwrites key material once it is no longer needed (best effort on the JVM). */
fun ByteArray.wipe() = fill(0)
