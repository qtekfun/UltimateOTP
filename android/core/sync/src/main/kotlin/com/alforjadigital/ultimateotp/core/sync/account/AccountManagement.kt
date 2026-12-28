// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.sync.account

import com.alforjadigital.ultimateotp.core.crypto.CryptoException
import com.alforjadigital.ultimateotp.core.sync.AccountState
import com.alforjadigital.ultimateotp.core.sync.SyncEngine
import com.alforjadigital.ultimateotp.core.sync.SyncResult
import com.alforjadigital.ultimateotp.core.sync.SyncStore
import com.alforjadigital.ultimateotp.core.sync.api.AccountDeleted
import com.alforjadigital.ultimateotp.core.sync.api.ChangeEmailRequest
import com.alforjadigital.ultimateotp.core.sync.api.ConfirmEmailRequest
import com.alforjadigital.ultimateotp.core.sync.api.DeleteAccountRequest
import com.alforjadigital.ultimateotp.core.sync.api.EmailChangePending
import com.alforjadigital.ultimateotp.core.sync.api.Reauth
import com.alforjadigital.ultimateotp.core.sync.api.Signer
import com.alforjadigital.ultimateotp.core.sync.api.UotpApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** How the user proves who they are for a dangerous action (contract 1.2.0 `Reauth`). */
sealed interface ReauthProof {
    /** The 6-digit code emailed by [AccountManagement.requestEmailCode]. */
    data class EmailCode(
        val code: String,
    ) : ReauthProof

    /** The account password, proven with SRP (the password itself is never sent). */
    class Password(
        val password: String,
    ) : ReauthProof {
        override fun toString(): String = "Password(<redacted>)"
    }
}

/** What "sign out everywhere else" did. */
data class SignedOutOthers(
    val revoked: Int,
    /** True when the vault key was rotated right after (needed so the signed-out devices cannot read new data). */
    val rotated: Boolean,
)

/**
 * The account routes of contract 1.2.0 on top of the signed device: delete the account, change
 * the email, sign out every other device, export everything. Every dangerous action needs a
 * fresh proof; local state changes only after the server said yes.
 */
class AccountManagement(
    private val store: SyncStore,
    private val engine: SyncEngine,
    private val apiFor: (String) -> UotpApi,
) {
    private suspend fun account(): AccountState = store.account() ?: error("no account")

    private fun api(account: AccountState): UotpApi = apiFor(account.serverUrl).also { it.clockOffset = account.clockOffset }

    private fun signer(account: AccountState) = Signer(store.deviceKeys(), account.deviceId)

    /** Emails a fresh code to the account's own address (the alternative to proving the password). */
    suspend fun requestEmailCode() {
        val account = account()
        api(account).reauthEmailCode(signer(account))
    }

    /**
     * Deletes the account and its server data for good. On success the device forgets the account
     * and keeps its entries as a local, offline vault.
     */
    suspend fun deleteAccount(proof: ReauthProof): AccountDeleted {
        val account = account()
        val result = api(account).deleteAccount(signer(account), DeleteAccountRequest(reauth(account, proof)))
        store.leaveAccount()
        return result
    }

    /** Starts the change: a code goes to [newEmail]; [confirmEmailChange] finishes it. */
    suspend fun requestEmailChange(
        newEmail: String,
        proof: ReauthProof,
        lang: String? = null,
    ): EmailChangePending {
        val account = account()
        val reauth = reauth(account, proof)
        return api(account).requestEmailChange(signer(account), ChangeEmailRequest(newEmail.trim().lowercase(), lang, reauth))
    }

    /** @return the account's new address. */
    suspend fun confirmEmailChange(code: String): String {
        val account = account()
        return api(account).confirmEmailChange(signer(account), ConfirmEmailRequest(code.trim())).email
    }

    /**
     * Revokes every other device, then rotates the vault key so they cannot read anything new.
     * Rotation needs [recoveryWords], checked before anything is revoked, and [proof]. Without the
     * words, or if the rotation fails, the devices are still signed out and
     * [SignedOutOthers.rotated] is false: the sync screen keeps asking for it.
     */
    suspend fun signOutOthers(
        recoveryWords: String? = null,
        proof: ReauthProof? = null,
    ): SignedOutOthers {
        recoveryWords?.let { engine.checkRecoveryWords(it) }
        val account = account()
        val result = api(account).revokeOthers(signer(account))
        var rotated = false
        if (recoveryWords != null && result.revoked.isNotEmpty()) {
            val outcome = withContext(Dispatchers.Default) { rotateOrNull(recoveryWords, proof) }
            rotated = outcome is SyncResult.Synced
        }
        return SignedOutOthers(result.revoked.size, rotated)
    }

    /** The devices are signed out by now, so a refused proof is reported as "not rotated", not as a failure. */
    private suspend fun rotateOrNull(
        recoveryWords: String,
        proof: ReauthProof?,
    ): SyncResult? =
        try {
            engine.rotate(recoveryWords, proof)
        } catch (_: CryptoException.AuthenticationFailed) {
            null
        }

    /** Everything the server holds for the account, as one JSON document (ciphertext and public keys only). */
    suspend fun exportEverything(): String {
        val account = account()
        return api(account).exportAccount(signer(account))
    }

    private suspend fun reauth(
        account: AccountState,
        proof: ReauthProof,
    ): Reauth = ReauthProver(api(account), signer(account)).prove(proof)
}
