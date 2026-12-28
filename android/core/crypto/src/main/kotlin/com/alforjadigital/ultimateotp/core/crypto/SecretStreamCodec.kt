// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.crypto

/** `crypto_secretstream_xchacha20poly1305`, as used by the export file and Ente's export. */
internal object SecretStreamCodec {
    const val HEADER_BYTES = 24
    const val ABYTES = 17
    const val TAG_MESSAGE: Byte = 0
    const val TAG_FINAL: Byte = 3

    class Pusher(
        key: ByteArray,
    ) {
        private val state: LibSodium.StreamState
        val header: ByteArray

        init {
            Sodium.init()
            val (newState, newHeader) = LibSodium.streamInitPush(key)
            state = newState
            header = newHeader
        }

        fun push(
            message: ByteArray,
            ad: ByteArray,
            final: Boolean,
        ): ByteArray = LibSodium.streamPush(state, message, ad, if (final) TAG_FINAL else TAG_MESSAGE)
    }

    class Puller(
        key: ByteArray,
        header: ByteArray,
    ) {
        private val state: LibSodium.StreamState

        init {
            Sodium.init()
            if (header.size != HEADER_BYTES) invalidFormat("bad secretstream header")
            state = LibSodium.streamInitPull(key, header)
        }

        /** @return the plaintext and whether the chunk carried `TAG_FINAL`. */
        fun pull(
            chunk: ByteArray,
            ad: ByteArray,
        ): Pair<ByteArray, Boolean> {
            if (chunk.size < ABYTES) invalidFormat("truncated chunk")
            val (message, tag) = LibSodium.streamPull(state, chunk, ad) ?: throw CryptoException.AuthenticationFailed()
            return when (tag) {
                TAG_MESSAGE -> message to false
                TAG_FINAL -> message to true
                else -> invalidFormat("unexpected secretstream tag")
            }
        }
    }
}
