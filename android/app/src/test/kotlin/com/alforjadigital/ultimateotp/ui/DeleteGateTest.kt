// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui

import com.alforjadigital.ultimateotp.auth.AuthGate
import com.alforjadigital.ultimateotp.auth.AuthReason
import com.alforjadigital.ultimateotp.auth.GateResult
import com.alforjadigital.ultimateotp.auth.Notice
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

/** Every deletion asks for the fingerprint again, however recent the last one is. */
class DeleteGateTest {
    private val gate = AuthGate()
    private var deleted = 0
    private val asked = mutableListOf<AuthReason>()

    /** Runs [operation] and answers the prompt it shows, if any. */
    private fun <T> answering(
        accept: Boolean,
        operation: suspend () -> T,
    ): T =
        runBlocking {
            val result = async(start = CoroutineStart.UNDISPATCHED) { operation() }
            gate.prompt.value?.let {
                asked += it.reason
                if (accept) it.succeed() else it.fail("cancelled")
            }
            result.await()
        }

    private fun delete(
        accept: Boolean = true,
        ask: Boolean = true,
    ) = answering(accept) { gate.delete(ask) { ++deleted } }

    @Test
    fun `each deletion asks, also right after opening the app or after another one`() {
        answering(accept = true) { gate.unlock(ask = true) {} }
        assertEquals(GateResult.Done(1), delete())
        assertEquals(GateResult.Done(2), delete())
        assertEquals(listOf(AuthReason.UNLOCK, AuthReason.DELETE, AuthReason.DELETE), asked)
    }

    @Test
    fun `nothing is deleted when the prompt is dismissed`() {
        assertEquals(GateResult.Declined, delete(accept = false))
        assertEquals(0, deleted)
        assertEquals(Notice.Cancelled, gate.notice.value)
    }

    @Test
    fun `a phone without a screen lock has nothing to ask for`() {
        assertEquals(GateResult.Done(1), delete(ask = false))
        assertEquals(emptyList<AuthReason>(), asked)
        assertNull(gate.prompt.value)
    }
}
