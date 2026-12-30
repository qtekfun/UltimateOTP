// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.crypto

import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters
import java.security.SecureRandom

/**
 * X-Wing (draft-connolly-cfrg-xwing-kem): ML-KEM-768 and X25519 together, so a secret sent to a device stays secret while either of
 * the two holds. It comes from Bouncy Castle because the libsodium of the bindings has no post-quantum KEM. Pinned by the draft's
 * own vectors (XWingTest).
 */
internal object XWing {
    /** The whole secret key is this seed. */
    const val SEED_BYTES = 32
    const val PUBLIC_BYTES = 1216
    const val CIPHERTEXT_BYTES = 1120

    class Encapsulated(
        val sharedSecret: ByteArray,
        val ciphertext: ByteArray,
    )

    fun publicKey(seed: ByteArray): ByteArray {
        if (seed.size != SEED_BYTES) invalidFormat("bad X-Wing seed length")
        return XWingPrivateKeyParameters(seed).publicKeyParameters.encoded
    }

    /** A new 32-byte secret for the owner of [publicKey]. */
    fun encapsulate(publicKey: ByteArray): Encapsulated {
        if (publicKey.size != PUBLIC_BYTES) invalidFormat("bad X-Wing public key length")
        val made =
            try {
                XWingKEMGenerator(SecureRandom()).generateEncapsulated(XWingPublicKeyParameters(publicKey))
            } catch (e: IllegalArgumentException) {
                // A key that is not a valid ML-KEM encoding, or an X25519 point of low order.
                throw CryptoException.InvalidFormat("bad X-Wing public key", e)
            } catch (e: IllegalStateException) {
                throw CryptoException.InvalidFormat("bad X-Wing public key", e)
            }
        return Encapsulated(made.secret, made.encapsulation)
    }

    /**
     * The secret inside [ciphertext]. An altered ciphertext gives another secret rather than an error (implicit rejection), so the
     * caller must always check an AEAD made with it.
     */
    fun decapsulate(
        seed: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        if (seed.size != SEED_BYTES || ciphertext.size != CIPHERTEXT_BYTES) invalidFormat("bad X-Wing lengths")
        return try {
            XWingKEMExtractor(XWingPrivateKeyParameters(seed)).extractSecret(ciphertext)
        } catch (e: IllegalStateException) {
            throw CryptoException.AuthenticationFailed(cause = e)
        }
    }
}
