// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.qtekfun.ultimateotp.core.crypto

import com.ionspin.kotlin.crypto.kdf.Kdf

/**
 * The wrap kinds of crypto-format.md §4.2. Codes 1 and 3 were the vault key and the recovery key under the password; they are retired
 * and never reused (decision 26: nothing on the server opens with the password).
 */
enum class WrapKind(
    val code: Int,
) {
    RECOVERY(2),
}

/** `u8 0x01 || nonce[24] || AEAD(K, nonce, payload, "UOTP-WRAP-v1" || kind || epoch)`. */
object KeyWrap {
    const val VERSION = 1
    const val WRAPPED_KEY_BYTES = 32
    const val BYTES = 1 + Aead.NONCE_BYTES + WRAPPED_KEY_BYTES + Aead.TAG_BYTES
    private const val LABEL = "UOTP-WRAP-v1"

    fun wrap(
        kind: WrapKind,
        key: ByteArray,
        payload: ByteArray,
        keyEpoch: Long,
        nonce: ByteArray = Sodium.random(Aead.NONCE_BYTES),
    ): ByteArray {
        require(payload.size == WRAPPED_KEY_BYTES) { "payload must be a 32-byte key" }
        val ct = Aead.encrypt(key, nonce, payload, ad(kind, keyEpoch))
        return ByteWriter()
            .u8(VERSION)
            .bytes(nonce)
            .bytes(ct)
            .toByteArray()
    }

    /** @throws CryptoException.AuthenticationFailed for a wrong recovery key. */
    fun unwrap(
        kind: WrapKind,
        key: ByteArray,
        wrap: ByteArray,
        keyEpoch: Long,
    ): ByteArray {
        if (wrap.size != BYTES) invalidFormat("bad wrap length")
        val r = ByteReader(wrap)
        if (r.u8() != VERSION) invalidFormat("unknown wrap version")
        val nonce = r.bytes(Aead.NONCE_BYTES)
        return Aead.decrypt(key, nonce, r.rest(), ad(kind, keyEpoch))
    }

    private fun ad(
        kind: WrapKind,
        keyEpoch: Long,
    ): ByteArray =
        ByteWriter()
            .ascii(LABEL)
            .u8(kind.code)
            .u32(keyEpoch)
            .toByteArray()
}

/** Creates and opens the account's recovery wrap: the vault key under the 24 words. */
object VaultKeyWraps {
    private const val RECOVERY_CONTEXT = "uotprcvy"
    private const val RECOVERY_SUBKEY_ID = 1u

    /** `KEK_rk = crypto_kdf_derive_from_key(32, 1, "uotprcvy", RK)`. */
    fun recoveryKek(recoveryKey: ByteArray): ByteArray {
        Sodium.init()
        return Kdf
            .deriveFromKey(RECOVERY_SUBKEY_ID, PasswordKdf.KEY_BYTES, RECOVERY_CONTEXT, recoveryKey.asUByteArray())
            .asByteArray()
    }

    /** The wrap of [vaultKey] of [keyEpoch] for the owner of [recoveryKey], base64url. */
    fun forRecovery(
        vaultKey: ByteArray,
        keyEpoch: Long,
        recoveryKey: ByteArray,
    ): String {
        val kek = recoveryKek(recoveryKey)
        try {
            return B64u.encode(KeyWrap.wrap(WrapKind.RECOVERY, kek, vaultKey, keyEpoch))
        } finally {
            kek.wipe()
        }
    }

    fun openWithRecoveryKey(
        recoveryKey: ByteArray,
        recoveryWrap: String,
        keyEpoch: Long,
    ): ByteArray {
        val kek = recoveryKek(recoveryKey)
        try {
            return KeyWrap.unwrap(WrapKind.RECOVERY, kek, B64u.decode(recoveryWrap), keyEpoch)
        } finally {
            kek.wipe()
        }
    }
}
