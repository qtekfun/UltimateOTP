// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.sync.model

import com.alforjadigital.ultimateotp.core.otp.OtpParams

/**
 * Entries that make the same codes. Each of [variants] holds the entries whose data is also the
 * same, oldest first; more than one variant means something differs and only the user can choose.
 */
data class DuplicateGroup(
    val variants: List<List<VaultItem>>,
) {
    /** True if the entries differ in something besides the code. */
    val needsChoice: Boolean get() = variants.size > 1

    /** The entries that can go without losing anything: all but the oldest of each variant. */
    val identicalCopies: List<VaultItem> get() = variants.flatMap { it.drop(1) }
}

/** Finds entries that make the same codes, whatever they are called. */
object Duplicates {
    /** Groups of two or more of [items], in display order. */
    fun find(items: List<VaultItem>): List<DuplicateGroup> =
        ItemOrder
            .sorted(items)
            .groupBy { CodeKey(it.otp) }
            .values
            .filter { it.size > 1 }
            .map { DuplicateGroup(variants(it)) }

    fun sameCode(
        a: VaultItem,
        b: VaultItem,
    ): Boolean = CodeKey(a.otp) == CodeKey(b.otp)

    /** Same fields written by a newer version, which this one cannot show. */
    fun sameOtherData(
        a: VaultItem,
        b: VaultItem,
    ): Boolean = a.extra == b.extra

    private fun variants(items: List<VaultItem>): List<List<VaultItem>> {
        val variants = mutableListOf<MutableList<VaultItem>>()
        for (item in items) {
            val same = variants.firstOrNull { it.first().sameContent(item) }
            if (same != null) same += item else variants += mutableListOf(item)
        }
        // By facts that never change, so that two phones cleaning at the same time keep the same entry.
        return variants.map { v -> v.sortedWith(compareBy({ it.created }, { it.id })) }
    }

    /** What the code depends on. The counter is not in it: it moves with use. */
    private class CodeKey(
        private val otp: OtpParams,
    ) {
        override fun equals(other: Any?): Boolean =
            other is CodeKey &&
                otp.type == other.otp.type &&
                otp.secret.contentEquals(other.otp.secret) &&
                otp.algorithm == other.otp.algorithm &&
                otp.digits == other.otp.digits &&
                otp.period == other.otp.period

        override fun hashCode(): Int = otp.secret.contentHashCode()
    }
}
