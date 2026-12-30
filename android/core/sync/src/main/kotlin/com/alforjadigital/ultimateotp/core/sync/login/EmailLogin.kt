// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.sync.login

/**
 * New-device login like Ente Auth (decisions 6 and 13): email, a 6-digit code sent by email,
 * then the SRP-6a proof of the password (crypto-format.md §4.4), which registers this device's
 * keys, and last the 24 recovery words, which open the vault key (decision 26). The HTTP shapes come from contracts/openapi.yaml.
 */
interface EmailLogin {
    /** Progress of one login, returned by each step. Kept in memory only. */
    class Ticket(
        val server: String,
        val email: String,
        val codeRequired: Boolean = true,
    )

    /** Asks the server to email a code. @return when a new code may be requested (Unix seconds). */
    suspend fun requestCode(
        server: String,
        email: String,
    ): Pair<Ticket, Long>

    /** Checks the emailed code (10 minutes, at most 5 attempts on the server); "" when none is required. */
    suspend fun verifyCode(
        ticket: Ticket,
        code: String,
    ): Ticket

    /** SRP proof, server proof check and device registration; [unlock] must follow. */
    suspend fun complete(
        ticket: Ticket,
        password: String,
        label: String,
    )

    /** Opens the vault key with the 24 [words]; after wrong ones it can be called again. */
    suspend fun unlock(
        ticket: Ticket,
        words: String,
    )
}

/** Until the server publishes the login routes in the contract: every step reports it. */
class EmailLoginUnavailable : EmailLogin {
    override suspend fun requestCode(
        server: String,
        email: String,
    ): Pair<EmailLogin.Ticket, Long> = unavailable()

    override suspend fun verifyCode(
        ticket: EmailLogin.Ticket,
        code: String,
    ): EmailLogin.Ticket = unavailable()

    override suspend fun complete(
        ticket: EmailLogin.Ticket,
        password: String,
        label: String,
    ): Unit = unavailable()

    override suspend fun unlock(
        ticket: EmailLogin.Ticket,
        words: String,
    ): Unit = unavailable()

    private fun unavailable(): Nothing = throw UnsupportedOperationException("login routes not in the contract yet")
}
