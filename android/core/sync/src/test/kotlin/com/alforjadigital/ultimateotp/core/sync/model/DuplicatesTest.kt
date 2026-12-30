// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.sync.model

import com.alforjadigital.ultimateotp.core.otp.OtpAlgorithm
import com.alforjadigital.ultimateotp.core.otp.OtpParams
import com.alforjadigital.ultimateotp.core.otp.OtpType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.UUID

class DuplicatesTest {
    private val otp = OtpParams(OtpType.TOTP, ByteArray(10) { 1 }, issuer = "Bank", label = "bob")

    private fun item(
        n: Int,
        otp: OtpParams = this.otp,
    ) = VaultItem(UUID(0L, n.toLong()), otp, created = 100L - n, updated = 0, updatedBy = VaultItem.LOCAL_DEVICE)

    @Test
    fun `identical entries need no choice and the oldest stays`() {
        val group = Duplicates.find(listOf(item(1), item(2), item(3))).single()
        assertFalse(group.needsChoice)
        assertEquals(listOf(item(2).id, item(1).id), group.identicalCopies.map { it.id })
    }

    @Test
    fun `any difference in the data needs a choice`() {
        val base = item(1)
        val others =
            listOf(
                item(2, otp.copy(issuer = "bank")),
                item(2, otp.copy(label = "Bob")),
                item(2, otp.copy(tags = listOf("work"))),
                item(2).copy(notes = "n"),
                item(2).copy(favorite = true),
                item(2).copy(icon = "github"),
                item(2).copy(autofill = listOf("example.com")),
            )
        for (other in others) {
            val group = Duplicates.find(listOf(base, other)).single()
            assertTrue(group.needsChoice)
            assertTrue(group.identicalCopies.isEmpty())
        }
    }

    @Test
    fun `a different code is not a duplicate, whatever the names`() {
        val different =
            listOf(
                otp,
                otp.copy(secret = ByteArray(10) { 2 }),
                otp.copy(digits = 8),
                otp.copy(period = 60),
                otp.copy(algorithm = OtpAlgorithm.SHA256),
                otp.copy(type = OtpType.HOTP),
            )
        assertTrue(Duplicates.find(different.mapIndexed { n, o -> item(n, o) }).isEmpty())
    }
}
