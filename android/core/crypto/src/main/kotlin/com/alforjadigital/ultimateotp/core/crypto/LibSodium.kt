// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.crypto

import com.sun.jna.Native
import com.sun.jna.NativeLibrary
import com.sun.jna.NativeLong
import com.sun.jna.Platform
import com.sun.jna.ptr.NativeLongByReference

/**
 * The functions of libsodium that the formats use, one call each. The library is the official one, built by
 * github.com/alforjadigital/ultimate-sodium (crypto-format.md §1.3).
 *
 * C reads and writes as many bytes as each function says, whatever the size of the array: every size is checked here
 * before the call. `size_t` is a [NativeLong] (4 bytes on 32-bit phones) and `unsigned long long` a [Long].
 */
@Suppress("TooManyFunctions") // One per function of the library.
internal object LibSodium {
    private const val KEY = 32
    private const val NONCE = 24
    private const val TAG = 16
    private const val STREAM_HEADER = 24
    private const val STREAM_EXTRA = 17
    private const val SIGN_PUBLIC = 32
    private const val SIGN_SECRET = 64
    private const val SIGN_SEED = 32
    private const val SIGNATURE = 64
    private const val KDF_CONTEXT = 8
    private const val PWHASH_SALT = 16

    /** `sodium_init` runs once, before anything else: it returns 0, or 1 if it had already run. */
    private val library: NativeLibrary by lazy {
        // On a computer JNA would take a libsodium installed in the system before the one of the classpath.
        val name =
            if (Platform.isAndroid()) {
                "sodium"
            } else {
                Native.extractFromResourcePath("sodium", LibSodium::class.java.classLoader).absolutePath
            }
        NativeLibrary.getInstance(name).also {
            check(it.getFunction("sodium_init").invokeInt(emptyArray()) >= 0) { "sodium_init failed" }
        }
    }

    /** The version written in the library. */
    val version: String get() = library.getFunction("sodium_version_string").invokeString(emptyArray(), false)

    fun load() {
        library
    }

    private fun call(
        function: String,
        vararg arguments: Any?,
    ): Int = library.getFunction(function).invokeInt(arguments)

    private fun must(result: Int) = check(result == 0) { "libsodium refused the call" }

    private fun ByteArray.sized(size: Int): ByteArray = also { require(it.size == size) { "expected $size bytes" } }

    private fun sizeT(value: Int) = NativeLong(value.toLong())

    fun random(size: Int): ByteArray = ByteArray(size).also { library.getFunction("randombytes_buf").invokeVoid(arrayOf(it, sizeT(size))) }

    fun aeadEncrypt(
        key: ByteArray,
        nonce: ByteArray,
        message: ByteArray,
        ad: ByteArray,
    ): ByteArray {
        val out = ByteArray(message.size + TAG)
        must(
            call(
                "crypto_aead_xchacha20poly1305_ietf_encrypt",
                out,
                null,
                message,
                message.size.toLong(),
                ad,
                ad.size.toLong(),
                null,
                nonce.sized(NONCE),
                key.sized(KEY),
            ),
        )
        return out
    }

    /** @return null if the tag does not verify. */
    fun aeadDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        ciphertext: ByteArray,
        ad: ByteArray,
    ): ByteArray? {
        require(ciphertext.size >= TAG) { "ciphertext too short" }
        val out = ByteArray(ciphertext.size - TAG)
        val result =
            call(
                "crypto_aead_xchacha20poly1305_ietf_decrypt",
                out,
                null,
                null,
                ciphertext,
                ciphertext.size.toLong(),
                ad,
                ad.size.toLong(),
                nonce.sized(NONCE),
                key.sized(KEY),
            )
        return out.takeIf { result == 0 }
    }

    /** The state of a stream is only read and written by libsodium. */
    class StreamState internal constructor(
        internal val bytes: ByteArray,
    )

    private fun newStreamState() = StreamState(ByteArray(call("crypto_secretstream_xchacha20poly1305_statebytes")))

    fun streamInitPush(key: ByteArray): Pair<StreamState, ByteArray> {
        val state = newStreamState()
        val header = ByteArray(STREAM_HEADER)
        must(call("crypto_secretstream_xchacha20poly1305_init_push", state.bytes, header, key.sized(KEY)))
        return state to header
    }

    fun streamPush(
        state: StreamState,
        message: ByteArray,
        ad: ByteArray,
        tag: Byte,
    ): ByteArray {
        val out = ByteArray(message.size + STREAM_EXTRA)
        must(
            call(
                "crypto_secretstream_xchacha20poly1305_push",
                state.bytes,
                out,
                null,
                message,
                message.size.toLong(),
                ad,
                ad.size.toLong(),
                tag,
            ),
        )
        return out
    }

    fun streamInitPull(
        key: ByteArray,
        header: ByteArray,
    ): StreamState {
        val state = newStreamState()
        must(call("crypto_secretstream_xchacha20poly1305_init_pull", state.bytes, header.sized(STREAM_HEADER), key.sized(KEY)))
        return state
    }

    /** @return the message and its tag, or null if the chunk does not verify. */
    fun streamPull(
        state: StreamState,
        chunk: ByteArray,
        ad: ByteArray,
    ): Pair<ByteArray, Byte>? {
        require(chunk.size >= STREAM_EXTRA) { "chunk too short" }
        val out = ByteArray(chunk.size - STREAM_EXTRA)
        val tag = ByteArray(1)
        val result =
            call(
                "crypto_secretstream_xchacha20poly1305_pull",
                state.bytes,
                out,
                null,
                tag,
                chunk,
                chunk.size.toLong(),
                ad,
                ad.size.toLong(),
            )
        return (out to tag.single()).takeIf { result == 0 }
    }

    /** @return the public and the secret key. */
    fun signKeypair(): Pair<ByteArray, ByteArray> {
        val public = ByteArray(SIGN_PUBLIC)
        val secret = ByteArray(SIGN_SECRET)
        must(call("crypto_sign_keypair", public, secret))
        return public to secret
    }

    fun signSecretFromSeed(seed: ByteArray): ByteArray {
        val secret = ByteArray(SIGN_SECRET)
        must(call("crypto_sign_seed_keypair", ByteArray(SIGN_PUBLIC), secret, seed.sized(SIGN_SEED)))
        return secret
    }

    fun signPublicOf(secret: ByteArray): ByteArray =
        ByteArray(SIGN_PUBLIC).also { must(call("crypto_sign_ed25519_sk_to_pk", it, secret.sized(SIGN_SECRET))) }

    fun sign(
        message: ByteArray,
        secret: ByteArray,
    ): ByteArray =
        ByteArray(SIGNATURE).also {
            must(call("crypto_sign_detached", it, null, message, message.size.toLong(), secret.sized(SIGN_SECRET)))
        }

    fun verify(
        signature: ByteArray,
        message: ByteArray,
        public: ByteArray,
    ): Boolean =
        call("crypto_sign_verify_detached", signature.sized(SIGNATURE), message, message.size.toLong(), public.sized(SIGN_PUBLIC)) == 0

    /** `crypto_kdf_derive_from_key`: a 32-byte subkey of [key]. */
    fun subkey(
        key: ByteArray,
        id: Long,
        context: String,
    ): ByteArray =
        ByteArray(KEY).also {
            must(
                call(
                    "crypto_kdf_derive_from_key",
                    it,
                    sizeT(it.size),
                    id,
                    context.toByteArray(Charsets.US_ASCII).sized(KDF_CONTEXT),
                    key.sized(KEY),
                ),
            )
        }

    fun blake2b(
        input: ByteArray,
        size: Int,
    ): ByteArray = ByteArray(size).also { must(call("crypto_generichash", it, sizeT(size), input, input.size.toLong(), null, sizeT(0))) }

    fun pad(
        message: ByteArray,
        block: Int,
    ): ByteArray {
        val padded = message.copyOf(message.size + block - message.size % block)
        must(call("sodium_pad", NativeLongByReference(), padded, sizeT(message.size), sizeT(block), sizeT(padded.size)))
        return padded
    }

    /** @return null if the padding is not valid. */
    fun unpad(
        padded: ByteArray,
        block: Int,
    ): ByteArray? {
        val size = NativeLongByReference()
        val result = call("sodium_unpad", size, padded, sizeT(padded.size), sizeT(block))
        return if (result == 0) padded.copyOf(size.value.toInt()) else null
    }

    /** `crypto_pwhash`. @return what it returns: not 0 when there is not enough memory. */
    fun pwhash(
        out: ByteArray,
        password: ByteArray,
        params: KdfParams,
    ): Int =
        call(
            "crypto_pwhash",
            out,
            out.size.toLong(),
            password,
            password.size.toLong(),
            params.salt.sized(PWHASH_SALT),
            params.opsLimit,
            NativeLong(params.memLimit),
            KdfParams.ALG_ARGON2ID13,
        )
}
