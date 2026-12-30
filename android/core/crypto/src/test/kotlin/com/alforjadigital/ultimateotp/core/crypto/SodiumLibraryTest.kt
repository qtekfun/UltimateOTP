// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

/** The library that runs is ours, and no call lets it read or write outside an array. */
class SodiumLibraryTest {
    private val key = ByteArray(32) { it.toByte() }
    private val nonce = ByteArray(24)

    @Test
    fun `the libsodium that runs is the version of the catalog, not one of the system`() {
        assertEquals(System.getProperty("uotp.sodium"), Sodium.version)
    }

    @Test
    fun `an array of another size is refused before libsodium sees it`() {
        val short = ByteArray(16)
        val calls =
            listOf<() -> Any?>(
                { LibSodium.aeadEncrypt(short, nonce, short, short) },
                { LibSodium.aeadEncrypt(key, short, short, short) },
                { LibSodium.aeadDecrypt(short, nonce, ByteArray(32), short) },
                { LibSodium.aeadDecrypt(key, nonce, ByteArray(15), short) },
                { LibSodium.streamInitPush(short) },
                { LibSodium.streamInitPull(key, short) },
                { LibSodium.streamPull(LibSodium.streamInitPush(key).first, short, short) },
                { LibSodium.signSecretFromSeed(short) },
                { LibSodium.signPublicOf(key) },
                { LibSodium.sign(short, key) },
                { LibSodium.verify(short, short, key) },
                { LibSodium.verify(ByteArray(64), short, short) },
                { LibSodium.subkey(short, 1, "uotpitem") },
                { LibSodium.subkey(key, 1, "short") },
            )
        calls.forEach { call -> assertThrows<IllegalArgumentException> { call() } }
    }

    @Test
    fun `padding goes up to the next block, a whole one when it already fits`() {
        for (size in listOf(0, 1, 255, 256, 257, 512)) {
            val message = ByteArray(size) { 7 }
            val padded = LibSodium.pad(message, 256)
            assertEquals((size / 256 + 1) * 256, padded.size)
            assertArrayEquals(message, LibSodium.unpad(padded, 256))
        }
        assertNull(LibSodium.unpad(ByteArray(256), 256))
    }

    @Test
    fun `empty messages and empty associated data go both ways`() {
        val empty = ByteArray(0)
        assertArrayEquals(empty, LibSodium.aeadDecrypt(key, nonce, LibSodium.aeadEncrypt(key, nonce, empty, empty), empty))
        val (push, header) = LibSodium.streamInitPush(key)
        val chunk = LibSodium.streamPush(push, empty, empty, 3)
        val (message, tag) = LibSodium.streamPull(LibSodium.streamInitPull(key, header), chunk, empty)!!
        assertArrayEquals(empty, message)
        assertEquals(3, tag.toInt())
    }
}
