// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.sync

import com.alforjadigital.ultimateotp.core.crypto.B64u
import com.alforjadigital.ultimateotp.core.crypto.CryptoException
import com.alforjadigital.ultimateotp.core.crypto.DeviceKeys
import com.alforjadigital.ultimateotp.core.crypto.SealedVaultKey
import com.alforjadigital.ultimateotp.core.otp.OtpAuthUri
import com.alforjadigital.ultimateotp.core.sync.account.ReauthProof
import com.alforjadigital.ultimateotp.core.sync.api.AccountKeys
import com.alforjadigital.ultimateotp.core.sync.api.Device
import com.alforjadigital.ultimateotp.core.sync.api.UotpApi
import com.alforjadigital.ultimateotp.core.sync.fake.FakeUotpServer
import com.alforjadigital.ultimateotp.core.sync.fake.InMemorySyncStore
import com.alforjadigital.ultimateotp.core.sync.fake.confirmDevice
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

/** A server (or whoever took it over) that lies about devices, keys and revocations never gets the vault key. */
class HostileServerTest {
    private val server = FakeUotpServer()
    private val http = OkHttpClient()
    private val password = ReauthProof.Password("correct horse")
    private lateinit var words: String

    @AfterEach
    fun close() = server.close()

    private class Phone(
        val store: InMemorySyncStore,
        val engine: SyncEngine,
    ) {
        val id: String get() = store.deviceId()
    }

    private fun phone(): Phone {
        val store = InMemorySyncStore { 1_000L }
        val api = { url: String -> UotpApi(url, http, nowSeconds = { server.now }) }
        return Phone(store, SyncEngine(store, api, kdfLadder = { listOf(2L to (16L shl 20)) }))
    }

    private fun otp(label: String) = OtpAuthUri.parse("otpauth://totp/Ex:$label?secret=JBSWY3DPEHPK3PXP")

    private suspend fun first(): Phone {
        val a = phone()
        a.store.add(otp("alice"))
        words = a.engine.bootstrap(server.url, server.issueToken(), password.password, "Phone A").joinToString(" ")
        a.engine.sync()
        return a
    }

    private suspend fun paired(
        by: Phone,
        label: String,
    ): Phone {
        val b = phone()
        val link = PairLink.parse(by.engine.startPairing().format())!!
        val joined = b.engine.joinPairing(link, label)
        by.engine.approvePairing(link.pairingId, by.engine.pairingCandidate(link.pairingId)!!.first)
        b.engine.adoptPairing(joined, label, b.engine.awaitPairing(joined)!!)
        b.engine.sync()
        return b
    }

    private suspend fun enrolled(label: String): Phone {
        val c = phone()
        c.engine.enrollWithRecoveryKey(server.url, server.issueToken(), words, label)
        c.engine.sync()
        return c
    }

    private suspend fun sealedFor(phone: Phone): AccountKeys {
        val account = phone.store.account()!!
        val api = UotpApi(server.url, http, nowSeconds = { server.now })
        return api.accountKeys(
            com.alforjadigital.ultimateotp.core.sync.api
                .Signer(phone.store.deviceKeys(), account.deviceId),
        )
    }

    // ---- pairing ------------------------------------------------------------------------------

    @Test
    fun `an approved pairing changes nothing until the words are confirmed`(): Unit =
        runBlocking {
            val attacker = first()
            val victim = phone()
            victim.store.add(otp("private"))
            val key = victim.store.vaultKey()
            val link = attacker.engine.startPairing()
            val joined = victim.engine.joinPairing(link, "Victim")
            attacker.engine.approvePairing(link.pairingId, attacker.engine.pairingCandidate(link.pairingId)!!.first)
            assertEquals("approved", victim.engine.awaitPairing(joined)!!.status)

            assertEquals(null, victim.store.account())
            assertThrows<IllegalStateException> { victim.store.deviceKeys() }
            assertArrayEquals(key, victim.store.vaultKey())
            assertEquals(SyncResult.NoAccount, victim.engine.sync())
            assertEquals(1, server.state.items.size) // only the attacker's own
        }

    @Test
    fun `a device with an account cannot be moved to another one`(): Unit =
        runBlocking {
            val a = first()
            val keys = a.store.deviceKeys()
            FakeUotpServer().use { other ->
                val link = PairLink(other.url, "pair_x", "uop_x", keys.ed25519PublicB64u)
                assertThrows<IllegalStateException> { a.engine.joinPairing(link, "A") }
                assertEquals(0, other.requests("/otp/v1/pairings/pair_x/join"))
            }
            assertEquals(keys.ed25519PublicB64u, a.store.deviceKeys().ed25519PublicB64u)
            assertInstanceOf(SyncResult.Synced::class.java, a.engine.sync())
        }

    @Test
    fun `both ends of a pairing are confirmed, and either can rotate`(): Unit =
        runBlocking {
            val a = first()
            val b = paired(a, "Phone B")
            assertTrue(a.engine.devices().all { it.trusted })
            assertTrue(b.engine.devices().all { it.trusted })
            assertEquals(
                a.engine.devices().map { it.words },
                b.engine
                    .devices()
                    .sortedBy { it.deviceId != a.id }
                    .map { it.words },
            )
            assertInstanceOf(SyncResult.Synced::class.java, b.engine.rotate(words, password))
            assertInstanceOf(SyncResult.Synced::class.java, a.engine.sync())
            assertEquals(2L, a.store.account()!!.keyEpoch)
        }

    // ---- who gets the new key -------------------------------------------------------------------

    @Test
    fun `a rotation uses the confirmed key, not the one the server lists`(): Unit =
        runBlocking {
            val a = first()
            val b = paired(a, "Phone B")
            val thief = DeviceKeys.generate()
            server.forgedDevices = { list -> list.map { if (it.deviceId == b.id) it.copy(kem = thief.kemPublicB64u) else it } }
            assertInstanceOf(SyncResult.Synced::class.java, a.engine.rotate(words, password))
            val sealed = B64u.decode(sealedFor(b).deviceKey!!.sealedVaultKey)
            val accountId = a.store.account()!!.accountId
            assertThrows<CryptoException> { SealedVaultKey.open(thief, sealed, 2, accountId) }
            assertArrayEquals(a.store.vaultKey(), SealedVaultKey.open(b.store.deviceKeys(), sealed, 2, accountId))
        }

    @Test
    fun `a device the server made up stops the rotation`(): Unit =
        runBlocking {
            val a = first()
            val thief = DeviceKeys.generate()
            val id = "dev_" + "Z".repeat(22)
            // One that says A added it, with a signature that is not A's.
            val fake = Device(id, "Phone B", thief.ed25519PublicB64u, thief.kemPublicB64u, "pairing", a.id, thief.signB64u(ByteArray(1)), 1)
            server.forgedDevices = { it + fake }
            assertEquals(SyncResult.DevicesToConfirm(listOf("Phone B")), a.engine.rotate(words, password))
            assertEquals(1L, a.store.account()!!.keyEpoch)
            assertFalse(
                a.engine
                    .devices()
                    .single { it.deviceId == id }
                    .trusted,
            )
        }

    @Test
    fun `a phone that logged in accepts the others' commits but gives them no key before it is told to`(): Unit =
        runBlocking {
            val a = first()
            val b = paired(a, "Phone B")
            val c = enrolled("Phone C")
            assertInstanceOf(SyncResult.Synced::class.java, c.engine.sync())
            a.engine.confirmDevice(c.id)
            assertEquals(SyncResult.DevicesToConfirm(listOf("Phone A", "Phone B")), c.engine.rotate(words, password))
            // B was certified by A: confirming A is enough for both.
            c.engine.confirmDevice(a.id)
            assertInstanceOf(SyncResult.Synced::class.java, c.engine.rotate(words, password))
            assertInstanceOf(SyncResult.Synced::class.java, a.engine.sync())
            b.engine.confirmDevice(c.id)
            assertInstanceOf(SyncResult.Synced::class.java, b.engine.sync())
        }

    @Test
    fun `a rotation without a valid proof changes nothing`(): Unit =
        runBlocking {
            val a = first()
            assertThrows<CryptoException.AuthenticationFailed> { a.engine.rotate(words, null) }
            assertThrows<CryptoException.AuthenticationFailed> { a.engine.rotate(words, ReauthProof.Password("wrong")) }
            assertEquals(1L, a.store.account()!!.keyEpoch)
            assertInstanceOf(SyncResult.Synced::class.java, a.engine.sync())
        }

    // ---- adopting a rotation --------------------------------------------------------------------

    @Test
    fun `a device left out of the rotation is distrusted even if the server hides its revocation`(): Unit =
        runBlocking {
            val a = first()
            val b = paired(a, "Phone B")
            val c = paired(a, "Phone C")
            b.engine.devices()
            assertTrue(
                b.engine
                    .devices()
                    .single { it.deviceId == c.id }
                    .trusted,
            )
            a.engine.revoke(c.id)
            server.forgedDevices = { list -> list.map { it.copy(revokedAt = null) } }
            // A knows it revoked C, whatever the list says.
            assertInstanceOf(SyncResult.Synced::class.java, a.engine.rotate(words, password))
            assertInstanceOf(SyncResult.Synced::class.java, b.engine.sync())
            val seen = b.engine.devices().single { it.deviceId == c.id }
            assertFalse(seen.trusted)
            assertFalse(seen.revoked)
            assertEquals(SyncResult.DevicesToConfirm(listOf("Phone C")), b.engine.rotate(words, password))
        }

    @Test
    fun `a rotation with a tampered list, another epoch or an unverified head is refused and the key stays`(): Unit =
        runBlocking {
            val a = first()
            val b = paired(a, "Phone B")
            a.engine.rotate(words, password)
            val old = b.store.vaultKey()

            suspend fun refused(why: String) {
                assertInstanceOf(SyncResult.Rejected::class.java, b.engine.sync(), why)
                assertEquals(1L, b.store.account()!!.keyEpoch, why)
                assertArrayEquals(old, b.store.vaultKey(), why)
            }
            server.forgedKeys = { it.copy(roster = null) }
            refused("no list")
            server.forgedKeys = { it.copy(roster = it.roster!!.copy(deviceIds = it.roster.deviceIds + "dev_x")) }
            refused("a longer list")
            server.forgedKeys = { it.copy(deviceKey = it.deviceKey!!.copy(keyEpoch = 3)) }
            refused("another epoch")
            server.forgedKeys = null
            val good = server.state
            server.state = good.copy(head = good.head.copy(signature = "A".repeat(86)))
            refused("bad head")
            server.state = good
            assertInstanceOf(SyncResult.Synced::class.java, b.engine.sync())
            assertArrayEquals(a.store.vaultKey(), b.store.vaultKey())
            server.state = good.copy(head = good.head.copy(keyEpoch = 1))
            assertInstanceOf(SyncResult.Rejected::class.java, b.engine.sync())
        }

    @Test
    fun `the same version with other contents is refused`(): Unit =
        runBlocking {
            val a = first()
            assertInstanceOf(SyncResult.Synced::class.java, a.engine.sync())
            val account = a.store.account()!!
            a.store.apply(emptyList(), emptyList(), account.copy(acceptedManifest = "another"))
            assertInstanceOf(SyncResult.Rejected::class.java, a.engine.sync())
        }
}
