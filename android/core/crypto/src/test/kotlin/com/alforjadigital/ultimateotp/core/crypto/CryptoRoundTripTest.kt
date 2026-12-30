// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.security.MessageDigest

class CryptoRoundTripTest {
    private val cheap = listOf(2L to (16L shl 20))

    @ParameterizedTest
    @ValueSource(ints = [0, 1, 63, 64, 65, 200])
    fun `export round-trips at chunk boundaries`(size: Int) {
        val plain = ByteArray(size) { it.toByte() }
        val file = ExportFile.write(plain, "pässword", cheap, chunkSize = 64)
        assertTrue(ExportFile.isExport(file))
        assertArrayEquals(plain, ExportFile.read(file, "pässword")) // NFD input, NFC-normalized
    }

    @Test
    fun `KDF ladder falls back and fails below its last rung`() {
        // Above crypto_pwhash_MEMLIMIT_MAX (4 TiB on 64-bit): libsodium refuses without allocating.
        val impossible = 1L shl 43
        val (params, key) = PasswordKdf.deriveNew("x", listOf(4L to impossible, 2L to (16L shl 20)))
        assertEquals(16L shl 20, params.memLimit)
        assertEquals(32, key.size)
        assertThrows<CryptoException.KdfFailed> { PasswordKdf.deriveNew("x", listOf(1L to impossible)) }
        assertThrows<CryptoException.InvalidFormat> { PasswordKdf.derive("x", KdfParams(1, 1L shl 31, ByteArray(16))) }
    }

    @Test
    fun `ladder starts at the rung that fits in free memory`() {
        val gib = 1L shl 30
        assertEquals(3, PasswordKdf.ladderFor(8 * gib).size)
        assertEquals(512L shl 20, PasswordKdf.ladderFor(gib).first().second)
        assertEquals(listOf(PasswordKdf.SENSITIVE_LADDER.last()), PasswordKdf.ladderFor(1L shl 20))
    }

    @Test
    fun `the recovery wrap opens with its words and epoch only`() {
        val vk = Sodium.random(32)
        val rk = RecoveryKey.generate()
        val wrap = VaultKeyWraps.forRecovery(vk, 3, rk)
        val typed = RecoveryKey.fromWords(RecoveryKey.toWords(rk).joinToString(", ").uppercase())
        assertArrayEquals(rk, typed)
        assertArrayEquals(vk, VaultKeyWraps.openWithRecoveryKey(typed, wrap, 3))
        assertEquals(24, RecoveryKey.toWords(rk).size)
        assertThrows<CryptoException.AuthenticationFailed> { VaultKeyWraps.openWithRecoveryKey(rk, wrap, 4) }
        assertThrows<CryptoException.AuthenticationFailed> { VaultKeyWraps.openWithRecoveryKey(RecoveryKey.generate(), wrap, 3) }
    }

    @Test
    fun `a sealed vault key that was altered or cut does not open`() {
        val vk = Sodium.random(32)
        val keys = DeviceKeys.generate()
        val sealed = SealedVaultKey.seal(vk, 1, "acc_x", keys.kemPublic)
        assertArrayEquals(vk, SealedVaultKey.open(keys, sealed, 1, "acc_x"))
        // One bit in the ML-KEM part, in the X25519 part, in the nonce and in the tag.
        for (at in listOf(1, 1 + 1088, 1 + XWing.CIPHERTEXT_BYTES, sealed.size - 1)) {
            val bad = sealed.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
            assertThrows<CryptoException>("byte $at") { SealedVaultKey.open(keys, bad, 1, "acc_x") }
        }
        assertThrows<CryptoException.InvalidFormat> { SealedVaultKey.open(keys, sealed.copyOf(sealed.size - 1), 1, "acc_x") }
        val old = sealed.copyOf().also { it[0] = 1 }
        assertThrows<CryptoException.InvalidFormat> { SealedVaultKey.open(keys, old, 1, "acc_x") }
        assertThrows<CryptoException.AuthenticationFailed> { SealedVaultKey.open(keys, sealed, 1, "acc_y") }
    }

    @Test
    fun `device keys survive the Keystore export`() {
        val keys = DeviceKeys.generate()
        val again = DeviceKeys.fromSecrets(keys.exportSecrets())
        assertArrayEquals(keys.ed25519Public, again.ed25519Public)
        assertArrayEquals(keys.kemPublic, again.kemPublic)
        val sig = again.sign("m".toByteArray())
        assertTrue(Ed25519.verify(keys.ed25519Public, "m".toByteArray(), sig))
        assertFalse(Ed25519.verify(keys.ed25519Public, "n".toByteArray(), sig))
    }

    @Test
    fun `base64url is canonical`() {
        assertEquals("AQID", B64u.encode(byteArrayOf(1, 2, 3)))
        assertThrows<CryptoException.InvalidFormat> { B64u.decode("AQID=") }
        assertThrows<CryptoException.InvalidFormat> { B64u.decode("AQ+D") }
        assertThrows<CryptoException.InvalidFormat> { B64u.decode("AR") } // non-zero trailing bits
        assertThrows<CryptoException.InvalidFormat> { B64u.decode("A") }
    }

    @Test
    fun `bundled BIP-39 list is the official one`() {
        val digest = MessageDigest.getInstance("SHA-256")
        val text = Bip39::class.java.getResourceAsStream("bip39-english.txt")!!.readBytes()
        val hex = digest.digest(text).joinToString("") { "%02x".format(it) }
        assertEquals("2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda", hex)
        assertEquals("abandon", Bip39.encode(ByteArray(32)).first())
        assertEquals("art", Bip39.encode(ByteArray(32)).last())
    }
}
