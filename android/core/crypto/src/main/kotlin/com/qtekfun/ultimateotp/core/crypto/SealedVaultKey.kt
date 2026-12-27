// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.qtekfun.ultimateotp.core.crypto

import com.ionspin.kotlin.crypto.kdf.Kdf
import java.security.MessageDigest

/**
 * The vault key sealed to a device (crypto-format.md §5.3): X-Wing gives a one-time secret, and a key derived from it encrypts the
 * vault key, so what the server stores stays closed even to a future quantum computer.
 *
 * `u8 0x02 || xwing_ct[1120] || nonce[24] || AEAD(K, nonce, VK, AD)` with `K = KDF(shared, 1, "uotpseal")` and
 * `AD = "UOTP-GRANT-v2" || u32be epoch || SHA-256(recipient key) || account_id`.
 */
object SealedVaultKey {
    const val VERSION = 2
    const val BYTES = 1 + XWing.CIPHERTEXT_BYTES + Aead.NONCE_BYTES + Aead.KEY_BYTES + Aead.TAG_BYTES
    private const val LABEL = "UOTP-GRANT-v2"
    private const val CONTEXT = "uotpseal"

    fun seal(
        vaultKey: ByteArray,
        keyEpoch: Long,
        accountId: String,
        recipientKem: ByteArray,
    ): ByteArray {
        require(vaultKey.size == Aead.KEY_BYTES) { "the vault key is 32 bytes" }
        val sent = XWing.encapsulate(recipientKem)
        val key = keyOf(sent.sharedSecret)
        try {
            val nonce = Sodium.random(Aead.NONCE_BYTES)
            return ByteWriter()
                .u8(VERSION)
                .bytes(sent.ciphertext)
                .bytes(nonce)
                .bytes(Aead.encrypt(key, nonce, vaultKey, ad(keyEpoch, accountId, recipientKem)))
                .toByteArray()
        } finally {
            key.wipe()
        }
    }

    /**
     * Opens a sealed key after the caller verified its seal signature with a pinned device.
     * @throws CryptoException if it is not for this device, [accountId] and [keyEpoch], or was altered.
     */
    fun open(
        keys: DeviceKeys,
        sealed: ByteArray,
        keyEpoch: Long,
        accountId: String,
    ): ByteArray {
        if (sealed.size != BYTES) invalidFormat("bad sealed key length")
        val r = ByteReader(sealed)
        if (r.u8() != VERSION) invalidFormat("unknown sealed key version")
        val key = keyOf(keys.decapsulate(r.bytes(XWing.CIPHERTEXT_BYTES)))
        try {
            val nonce = r.bytes(Aead.NONCE_BYTES)
            return Aead.decrypt(key, nonce, r.rest(), ad(keyEpoch, accountId, keys.kemPublic))
        } finally {
            key.wipe()
        }
    }

    /** Wipes [shared]. */
    private fun keyOf(shared: ByteArray): ByteArray {
        Sodium.init()
        try {
            return Kdf.deriveFromKey(1u, Aead.KEY_BYTES, CONTEXT, shared.asUByteArray()).asByteArray()
        } finally {
            shared.wipe()
        }
    }

    private fun ad(
        keyEpoch: Long,
        accountId: String,
        recipientKem: ByteArray,
    ): ByteArray =
        ByteWriter()
            .ascii(LABEL)
            .u32(keyEpoch)
            .bytes(MessageDigest.getInstance("SHA-256").digest(recipientKem))
            .bytes(accountId.toByteArray())
            .toByteArray()
}

/** The six words both screens show while pairing (crypto-format.md §5.4). */
object Sas {
    private const val WORDS = 6
    private const val BITS_PER_WORD = 11
    private const val WORD_MASK = 0x7FF
    private const val DIGEST_BYTES = 32
    private const val USED_BYTES = 9
    private const val SPARE_BITS = USED_BYTES * 8 - WORDS * BITS_PER_WORD

    /** The words of one device by itself: every screen that lists it shows the same ones. */
    fun deviceWords(
        ed25519: ByteArray,
        kem: ByteArray,
    ): List<String> = words(ed25519, ed25519, kem)

    fun words(
        approverEd25519: ByteArray,
        joinerEd25519: ByteArray,
        joinerKem: ByteArray,
    ): List<String> {
        Sodium.init()
        val input =
            ByteWriter()
                .ascii("UOTP-SAS-v2")
                .bytes(approverEd25519)
                .bytes(joinerEd25519)
                .bytes(joinerKem)
                .toByteArray()
        val digest =
            com.ionspin.kotlin.crypto.generichash.GenericHash
                .genericHash(input.asUByteArray(), DIGEST_BYTES, null)
                .asByteArray()
        val bits = java.math.BigInteger(1, digest.copyOf(USED_BYTES)).shiftRight(SPARE_BITS)
        return List(WORDS) { i -> Bip39.wordlist[bits.shiftRight(BITS_PER_WORD * (WORDS - 1 - i)).toInt() and WORD_MASK] }
    }
}
