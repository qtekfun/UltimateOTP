// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.sync.account

import com.alforjadigital.ultimateotp.core.crypto.B64u
import com.alforjadigital.ultimateotp.core.crypto.KdfParams
import com.alforjadigital.ultimateotp.core.crypto.PasswordKdf
import com.alforjadigital.ultimateotp.core.crypto.Sodium
import com.alforjadigital.ultimateotp.core.crypto.Srp
import com.alforjadigital.ultimateotp.core.crypto.wipe
import com.alforjadigital.ultimateotp.core.sync.api.Reauth
import com.alforjadigital.ultimateotp.core.sync.api.ReauthSrpProof
import com.alforjadigital.ultimateotp.core.sync.api.ReauthSrpRequest
import com.alforjadigital.ultimateotp.core.sync.api.Signer
import com.alforjadigital.ultimateotp.core.sync.api.UotpApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Turns a [ReauthProof] into what the server asks for before a dangerous change: the emailed code or an SRP proof. */
internal class ReauthProver(
    private val api: UotpApi,
    private val signer: Signer,
) {
    suspend fun prove(proof: ReauthProof): Reauth =
        when (proof) {
            is ReauthProof.EmailCode -> Reauth(emailCode = proof.code.trim())
            is ReauthProof.Password -> Reauth(srp = srpProof(proof.password))
        }

    private suspend fun srpProof(password: String): ReauthSrpProof {
        val privateA = Sodium.random(SRP_PRIVATE_BYTES)
        // `A` depends only on the private value: the handshake's identity and salt come with `B`.
        val publicA = Srp.start(ByteArray(KEY_BYTES), "", ByteArray(0), privateA = privateA).publicA
        val session = api.reauthSrp(signer, ReauthSrpRequest(B64u.encode(publicA)))
        return withContext(Dispatchers.Default) {
            val params = KdfParams.decode(B64u.decode(session.passwordKdf)).checkReaderLimits()
            val kek = PasswordKdf.derive(password, params)
            try {
                val srp = Srp.start(kek, session.srpUserId, B64u.decode(session.srpSalt), privateA = privateA)
                ReauthSrpProof(session.sessionId, B64u.encode(srp.proof(B64u.decode(session.srpB))))
            } finally {
                kek.wipe()
                privateA.wipe()
            }
        }
    }

    private companion object {
        const val SRP_PRIVATE_BYTES = 64
        const val KEY_BYTES = 32
    }
}
