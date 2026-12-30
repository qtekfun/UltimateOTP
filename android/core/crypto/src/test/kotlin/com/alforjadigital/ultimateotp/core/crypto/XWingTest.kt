// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.crypto

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.util.HexFormat

class XWingTest {
    private val seed = ByteArray(XWing.SEED_BYTES) { it.toByte() }

    /** The three vectors of draft-connolly-cfrg-xwing-kem (spec/test-vectors.json of its repository). */
    @Test
    fun `the draft's own vectors`() {
        val text = requireNotNull(javaClass.getResource("/xwing-vectors.json")).readText()
        val vectors = Json.parseToJsonElement(text).jsonArray.map { it.jsonObject }
        assertEquals(3, vectors.size)
        for (v in vectors) {
            fun hex(name: String) = HexFormat.of().parseHex(v.getValue(name).jsonPrimitive.content)
            assertArrayEquals(hex("pk"), XWing.publicKey(hex("sk")))
            assertArrayEquals(hex("ss"), XWing.decapsulate(hex("sk"), hex("ct")))
        }
    }

    @Test
    fun `the owner of the key gets the secret, and an altered or misdirected one is another secret`() {
        val made = XWing.encapsulate(XWing.publicKey(seed))
        assertArrayEquals(made.sharedSecret, XWing.decapsulate(seed, made.ciphertext))
        val altered = made.ciphertext.copyOf().also { it[5] = (it[5] + 1).toByte() }
        assertFalse(made.sharedSecret.contentEquals(XWing.decapsulate(seed, altered)))
        assertFalse(made.sharedSecret.contentEquals(XWing.decapsulate(ByteArray(XWing.SEED_BYTES), made.ciphertext)))
    }

    @Test
    fun `bad keys are refused`() {
        val good = XWing.publicKey(seed)
        val lowOrder = good.copyOf().also { it.fill(0, XWing.PUBLIC_BYTES - 32) }
        val notMlKem = good.copyOf().also { it.fill(-1, 0, XWing.PUBLIC_BYTES - 32) }
        for (bad in listOf(lowOrder, notMlKem, good.copyOf(32))) {
            assertThrows<CryptoException.InvalidFormat> { XWing.encapsulate(bad) }
        }
        assertThrows<CryptoException.InvalidFormat> { XWing.decapsulate(seed, ByteArray(32)) }
    }
}
