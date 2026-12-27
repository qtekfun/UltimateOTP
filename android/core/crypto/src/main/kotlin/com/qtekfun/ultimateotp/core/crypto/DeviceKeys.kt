// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.qtekfun.ultimateotp.core.crypto

import com.ionspin.kotlin.crypto.signature.InvalidSignatureException
import com.ionspin.kotlin.crypto.signature.Signature

/**
 * A device's two key pairs (crypto-format.md §5.1): Ed25519 to sign and X-Wing (post-quantum hybrid) to
 * receive the vault key. The secret halves are wrapped by the Android
 * Keystore at rest; this class only holds them in memory while needed.
 */
class DeviceKeys(
    val ed25519Public: ByteArray,
    private val ed25519Secret: ByteArray,
    val kemPublic: ByteArray,
    private val kemSeed: ByteArray,
) {
    val ed25519PublicB64u: String get() = B64u.encode(ed25519Public)
    val kemPublicB64u: String get() = B64u.encode(kemPublic)

    fun sign(message: ByteArray): ByteArray {
        Sodium.init()
        return Signature.detached(message.asUByteArray(), ed25519Secret.asUByteArray()).asByteArray()
    }

    fun signB64u(message: ByteArray): String = B64u.encode(sign(message))

    /** The shared secret of an X-Wing [ciphertext] sent to this device; wrong ones only show in the AEAD made with it. */
    internal fun decapsulate(ciphertext: ByteArray): ByteArray = XWing.decapsulate(kemSeed, ciphertext)

    /** `ed25519_secret (64) || xwing_seed (32)`, for the Keystore wrap. Wipe after use. */
    fun exportSecrets(): ByteArray = ed25519Secret + kemSeed

    fun wipe() {
        ed25519Secret.wipe()
        kemSeed.wipe()
    }

    companion object {
        const val ED_SECRET_BYTES = 64
        const val PUBLIC_BYTES = 32
        const val SIGNATURE_BYTES = 64
        private const val ED_SEED_BYTES = 32

        fun generate(): DeviceKeys {
            Sodium.init()
            val sign = Signature.keypair()
            val seed = Sodium.random(XWing.SEED_BYTES)
            return DeviceKeys(sign.publicKey.asByteArray(), sign.secretKey.asByteArray(), XWing.publicKey(seed), seed)
        }

        /** Rebuilds the keys from [exportSecrets] (public halves are derived). */
        fun fromSecrets(secrets: ByteArray): DeviceKeys {
            if (secrets.size != ED_SECRET_BYTES + XWing.SEED_BYTES) invalidFormat("bad device secrets")
            val ed = secrets.copyOfRange(0, ED_SECRET_BYTES)
            val seed = secrets.copyOfRange(ED_SECRET_BYTES, secrets.size)
            return fromParts(ed, seed)
        }

        /** For test vectors: Ed25519 from a 32-byte seed, X-Wing from a fixed 32-byte seed. */
        fun fromSeed(
            edSeed: ByteArray,
            kemSeed: ByteArray,
        ): DeviceKeys {
            Sodium.init()
            require(edSeed.size == ED_SEED_BYTES) { "seed must be 32 bytes" }
            val sign = Signature.seedKeypair(edSeed.asUByteArray())
            return fromParts(sign.secretKey.asByteArray(), kemSeed.copyOf())
        }

        private fun fromParts(
            edSecret: ByteArray,
            kemSeed: ByteArray,
        ): DeviceKeys {
            Sodium.init()
            val edPublic = Signature.ed25519SkToPk(edSecret.asUByteArray()).asByteArray()
            return DeviceKeys(edPublic, edSecret, XWing.publicKey(kemSeed), kemSeed)
        }
    }
}

/** Ed25519 verification of another device's statements. */
object Ed25519 {
    fun verify(
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean {
        Sodium.init()
        if (publicKey.size != DeviceKeys.PUBLIC_BYTES || signature.size != DeviceKeys.SIGNATURE_BYTES) return false
        return try {
            Signature.verifyDetached(signature.asUByteArray(), message.asUByteArray(), publicKey.asUByteArray())
            true
        } catch (_: InvalidSignatureException) {
            false
        }
    }

    fun verifyB64u(
        publicKeyB64u: String,
        message: ByteArray,
        signatureB64u: String,
    ): Boolean =
        try {
            verify(B64u.decode(publicKeyB64u), message, B64u.decode(signatureB64u))
        } catch (_: CryptoException.InvalidFormat) {
            false
        }
}
