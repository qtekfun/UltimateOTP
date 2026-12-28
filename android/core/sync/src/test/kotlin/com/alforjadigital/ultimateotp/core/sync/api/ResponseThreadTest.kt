// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.sync.api

import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.asResponseBody
import okio.Buffer
import okio.ForwardingSource
import okio.buffer
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.Executors

/**
 * A body can arrive after its headers, so reading it is network work. On the main thread Android answers
 * with NetworkOnMainThreadException, and only when the body is late: here every read is seen.
 */
class ResponseThreadTest {
    private val readers = CopyOnWriteArraySet<Thread>()

    private fun client(
        status: Int,
        json: String,
    ) = OkHttpClient
        .Builder()
        .addInterceptor { chain ->
            val source =
                object : ForwardingSource(Buffer().writeUtf8(json)) {
                    override fun read(
                        sink: Buffer,
                        byteCount: Long,
                    ): Long {
                        readers += Thread.currentThread()
                        return super.read(sink, byteCount)
                    }
                }
            Response
                .Builder()
                .request(chain.request())
                .protocol(Protocol.HTTP_1_1)
                .code(status)
                .message("-")
                .body(source.buffer().asResponseBody())
                .build()
        }.build()

    private fun callFrom(client: OkHttpClient): Pair<Thread, Result<Any>> {
        val screen = Executors.newSingleThreadExecutor()
        return screen.asCoroutineDispatcher().use { dispatcher ->
            runBlocking(dispatcher) {
                Thread.currentThread() to runCatching { UotpApi("https://otp.example.invalid", client).recoveryKeys("token") }
            }
        }
    }

    @Test
    fun `an answer is not read on the caller's thread`() {
        val (caller, result) = callFrom(client(200, """{"account_id":"acc","key_epoch":3,"keys_revision":1,"recovery_wrap":"AA"}"""))
        assertTrue(result.isSuccess, result.toString())
        assertTrue(readers.isNotEmpty())
        assertFalse(caller in readers)
    }

    @Test
    fun `nor is a refusal`() {
        val (caller, result) = callFrom(client(403, """{"status":403,"code":"invalid_token"}"""))
        assertEquals("invalid_token", (result.exceptionOrNull() as ApiException).code)
        assertTrue(readers.isNotEmpty())
        assertFalse(caller in readers)
    }
}
