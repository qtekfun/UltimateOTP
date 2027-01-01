// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.sync

import com.alforjadigital.ultimateotp.core.crypto.RecoveryKey
import com.alforjadigital.ultimateotp.core.otp.OtpAuthUri
import com.alforjadigital.ultimateotp.core.sync.account.ReauthProof
import com.alforjadigital.ultimateotp.core.sync.api.ApiException
import com.alforjadigital.ultimateotp.core.sync.api.UotpApi
import com.alforjadigital.ultimateotp.core.sync.fake.FakeUotpServer
import com.alforjadigital.ultimateotp.core.sync.fake.InMemorySyncStore
import com.alforjadigital.ultimateotp.core.sync.fake.confirmDevice
import com.alforjadigital.ultimateotp.core.sync.login.SrpEmailLogin
import com.alforjadigital.ultimateotp.core.sync.model.ItemOrder
import com.alforjadigital.ultimateotp.core.sync.model.Merge
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class SyncEngineTest {
    private val server = FakeUotpServer()
    private val http = OkHttpClient()
    private val cheap = { listOf(2L to (16L shl 20)) }

    @AfterEach
    fun close() = server.close()

    private class Device(
        val store: InMemorySyncStore,
        val engine: SyncEngine,
    )

    private fun device(clock: () -> Long = { 1_000L }): Device {
        val store = InMemorySyncStore(clock)
        return Device(store, SyncEngine(store, { UotpApi(it, http, nowSeconds = { server.now }) }, kdfLadder = cheap))
    }

    private fun otp(label: String) = OtpAuthUri.parse("otpauth://totp/Ex:$label?secret=JBSWY3DPEHPK3PXP")

    /** The 24 words of the last [bootstrapped] account. */
    private lateinit var words: String

    private fun bootstrapped(): Device =
        runBlocking {
            val a = device()
            a.store.add(otp("alice"))
            words = a.engine.bootstrap(server.url, server.issueToken(), "correct horse", "Phone A").joinToString(" ")
            assertEquals(24, words.split(" ").size)
            assertInstanceOf(SyncResult.Synced::class.java, a.engine.sync())
            a
        }

    @Test
    fun `bootstrap uploads the offline vault, the recovery words bring it to a new device`(): Unit =
        runBlocking {
            val a = bootstrapped()
            assertEquals(1L, server.state.head.version)
            val b = device()
            b.store.add(otp("bob")) // B had its own offline items: they are merged into the account
            b.engine.enrollWithRecoveryKey(server.url, server.issueToken(), words, "Phone B")
            assertInstanceOf(SyncResult.Synced::class.java, b.engine.sync())
            assertEquals(listOf("alice", "bob"), b.store.items().map { it.otp.label })
            // B enrolled itself: A refuses its heads until the user confirms B on A (crypto-format.md §5.2).
            assertInstanceOf(SyncResult.Rejected::class.java, a.engine.sync())
            val viewB = a.engine.devices().single { it.deviceId == b.store.account()!!.deviceId }
            assertTrue(!viewB.trusted)
            a.engine.trustDevice(viewB)
            a.engine.sync()
            assertEquals(listOf("alice", "bob"), a.store.items().map { it.otp.label })
        }

    @Test
    fun `email code and SRP login from anywhere, like Ente`(): Unit =
        runBlocking {
            val a = bootstrapped()
            val b = device()
            val login = SrpEmailLogin(b.engine, { UotpApi(it, http, nowSeconds = { server.now }) })
            val (ticket, _) = login.requestCode(server.url, server.email)
            assertTrue(ticket.codeRequired)
            assertThrows<ApiException> { runBlocking { login.verifyCode(ticket, "000000") } }
            login.requestCode(server.url, server.email)
            login.verifyCode(ticket, server.lastEmailCode!!)
            assertThrows<com.alforjadigital.ultimateotp.core.crypto.CryptoException.AuthenticationFailed> {
                runBlocking { login.complete(ticket, "wrong password", "B") }
            }
            login.requestCode(server.url, server.email)
            login.verifyCode(ticket, server.lastEmailCode!!)
            login.complete(ticket, "correct horse", "Phone B")
            // The password only logs in: without the words this phone has nothing.
            assertEquals(null, b.store.account())
            assertThrows<com.alforjadigital.ultimateotp.core.crypto.CryptoException.AuthenticationFailed> {
                runBlocking { login.unlock(ticket, words.substringBeforeLast(" ") + " zebra") }
            }
            assertThrows<com.alforjadigital.ultimateotp.core.crypto.CryptoException.AuthenticationFailed> {
                runBlocking { login.unlock(ticket, RecoveryKey.toWords(RecoveryKey.generate()).joinToString(" ")) }
            }
            assertEquals(null, b.store.account())
            login.unlock(ticket, words) // the same login goes on: no new code, no new password
            assertInstanceOf(SyncResult.Synced::class.java, b.engine.sync())
            assertEquals(listOf("alice"), b.store.items().map { it.otp.label })
            assertEquals(2, b.engine.sessions().size)
            a.engine.sync()
        }

    @Test
    fun `recovery words, then a new password that works for SRP login`(): Unit =
        runBlocking {
            val a = device()
            a.store.add(otp("alice"))
            val words = a.engine.bootstrap(server.url, server.issueToken(), "forgotten", "A")
            a.engine.sync()
            val b = device()
            b.engine.enrollWithRecoveryKey(server.url, server.issueToken(), words.joinToString(" "), "B")
            // The old password is forgotten: the proof is a code sent to the account's address.
            assertThrows<com.alforjadigital.ultimateotp.core.crypto.CryptoException.AuthenticationFailed> {
                b.engine.changePassword("brand new pass", ReauthProof.EmailCode("000000"))
            }
            b.engine.requestReauthCode()
            b.engine.changePassword("brand new pass", ReauthProof.EmailCode(server.lastEmailCode!!))
            b.engine.sync()
            val c = device()
            val login = SrpEmailLogin(c.engine, { UotpApi(it, http, nowSeconds = { server.now }) })
            val (ticket, _) = login.requestCode(server.url, server.email)
            login.verifyCode(ticket, server.lastEmailCode!!)
            login.complete(ticket, "brand new pass", "C")
            login.unlock(ticket, words.joinToString(" "))
            c.engine.sync()
            assertEquals(listOf("alice"), c.store.items().map { it.otp.label })
        }

    @Test
    fun `a new recovery key replaces the old words and keeps the password`(): Unit =
        runBlocking {
            val a = device()
            a.store.add(otp("alice"))
            val oldWords = a.engine.bootstrap(server.url, server.issueToken(), "the password", "A")
            a.engine.sync()
            assertThrows<com.alforjadigital.ultimateotp.core.crypto.CryptoException.AuthenticationFailed> {
                a.engine.newRecoveryKey(ReauthProof.Password("not the password"))
            }
            val newWords = a.engine.newRecoveryKey(ReauthProof.Password("the password"))
            assertEquals(24, newWords.size)
            assertNotEquals(oldWords, newWords)
            val b = device()
            assertThrows<com.alforjadigital.ultimateotp.core.crypto.CryptoException.AuthenticationFailed> {
                b.engine.enrollWithRecoveryKey(server.url, server.issueToken(), oldWords.joinToString(" "), "B")
            }
            b.engine.enrollWithRecoveryKey(server.url, server.issueToken(), newWords.joinToString(" "), "B")
            val c = device()
            val login = SrpEmailLogin(c.engine, { UotpApi(it, http, nowSeconds = { server.now }) })
            val (ticket, _) = login.requestCode(server.url, server.email)
            login.verifyCode(ticket, server.lastEmailCode!!)
            login.complete(ticket, "the password", "C")
            login.unlock(ticket, newWords.joinToString(" "))
            c.engine.sync()
            assertEquals(listOf("alice"), c.store.items().map { it.otp.label })
        }

    @Test
    fun `pairing with matching words, then live edits flow both ways`(): Unit =
        runBlocking {
            val a = bootstrapped()
            val b = device()
            val link = a.engine.startPairing()
            val parsed = PairLink.parse(link.format())!!
            val joined = b.engine.joinPairing(parsed, "Phone B")
            val (candidate, wordsOnA) = a.engine.pairingCandidate(link.pairingId)!!
            assertEquals(joined.sasWords, wordsOnA)
            val waiting = async { b.engine.awaitPairing(joined, pollMillis = 10) }
            a.engine.approvePairing(link.pairingId, candidate)
            b.engine.adoptPairing(joined, "Phone B", waiting.await()!!)
            b.engine.sync()
            assertEquals(listOf("alice"), b.store.items().map { it.otp.label })

            val item = b.store.items().single()
            b.store.update(item.copy(notes = "from B"))
            b.engine.sync()
            a.engine.sync()
            assertEquals(
                "from B",
                a.store
                    .items()
                    .single()
                    .notes,
            )
            a.store.delete(item.id)
            a.engine.sync()
            b.engine.sync()
            assertTrue(b.store.items().isEmpty())
        }

    @Test
    fun `concurrent edits get a 409, merge and keep a conflict copy`(): Unit =
        runBlocking {
            var t = 1_000L
            val a = bootstrapped()
            val b = device { t }
            b.engine.enrollWithRecoveryKey(server.url, server.issueToken(), words, "B")
            b.engine.sync()
            a.engine.devices()
            a.engine.confirmDevice(b.store.account()!!.deviceId)
            val item = a.store.items().single()
            a.store.update(item.copy(otp = item.otp.copy(label = "edited on A")))
            t = 5_000L
            b.store.update(
                b.store
                    .items()
                    .single()
                    .copy(otp = item.otp.copy(label = "edited on B")),
            )
            a.engine.sync()
            val result = b.engine.sync() as SyncResult.Synced
            assertEquals(1, result.conflicts)
            a.engine.sync()
            val labels = a.store.items().map { it.otp.label }
            assertEquals(listOf("edited on A", "edited on B"), labels.sorted())
            assertTrue(
                a.store
                    .items()
                    .first { it.otp.label == "edited on A" }
                    .otp.tags
                    .contains(Merge.CONFLICT_TAG),
            )
        }

    @Test
    fun `a restored old server state is refused as a rollback, then re-seeded on request`(): Unit =
        runBlocking {
            val a = bootstrapped()
            val old = server.state
            a.store.add(otp("carol"))
            a.engine.sync()
            server.state = old
            val rejected = a.engine.sync()
            assertInstanceOf(SyncResult.Rejected::class.java, rejected)
            assertEquals(2, a.store.items().size) // nothing lost locally
            assertInstanceOf(SyncResult.Synced::class.java, a.engine.uploadLocalCopy())
            assertEquals(
                2,
                server.state.items.values
                    .count { !it.deleted },
            )
        }

    @Test
    fun `a head whose manifest does not match the items is refused`(): Unit =
        runBlocking {
            val a = bootstrapped()
            val b = device()
            b.engine.enrollWithRecoveryKey(server.url, server.issueToken(), words, "B")
            val s = server.state
            val (id, item) = s.items.entries.first()
            // The server swaps a blob but keeps the signed head: the manifest no longer matches.
            server.state = s.copy(items = s.items + (id to item.copy(blob = item.blob!!.reversed())))
            assertInstanceOf(SyncResult.Rejected::class.java, b.engine.sync())
            a.engine.sync()
        }

    @Test
    fun `clock skew is corrected from stale_request`(): Unit =
        runBlocking {
            val a = bootstrapped()
            server.now += 3_600
            a.store.add(otp("dave"))
            assertInstanceOf(SyncResult.Synced::class.java, a.engine.sync())
        }

    @Test
    fun `revoked device leaves the account, rotation keeps the others`(): Unit =
        runBlocking {
            val a = bootstrapped()
            val b = device()
            b.engine.enrollWithRecoveryKey(server.url, server.issueToken(), words, "B")
            b.engine.sync()
            a.engine.confirmDevice(b.store.account()!!.deviceId)
            val c = device()
            c.engine.enrollWithRecoveryKey(server.url, server.issueToken(), words, "C")
            c.engine.sync()
            val oldEpoch = a.store.account()!!.keyEpoch
            a.engine.revoke(c.store.account()!!.deviceId)
            assertEquals(SyncResult.Revoked, c.engine.sync())
            assertEquals(listOf("alice"), c.store.items().map { it.otp.label }) // kept locally
            assertThrows<com.alforjadigital.ultimateotp.core.crypto.CryptoException.AuthenticationFailed> {
                a.engine.rotate(RecoveryKey.toWords(RecoveryKey.generate()).joinToString(" "), ReauthProof.Password("correct horse"))
            }
            assertEquals(oldEpoch, a.store.account()!!.keyEpoch)
            assertInstanceOf(SyncResult.Synced::class.java, a.engine.rotate(words, ReauthProof.Password("correct horse")))
            assertNotEquals(oldEpoch, a.store.account()!!.keyEpoch)
            assertInstanceOf(SyncResult.Synced::class.java, b.engine.sync())
            assertEquals(a.store.account()!!.keyEpoch, b.store.account()!!.keyEpoch)
            assertEquals(listOf("alice"), b.store.items().map { it.otp.label })
            // The words still open the account after the rotation, and so does the password login.
            val d = device()
            d.engine.enrollWithRecoveryKey(server.url, server.issueToken(), words, "D")
            d.engine.sync()
            assertEquals(listOf("alice"), d.store.items().map { it.otp.label })
            a.engine.newRecoveryKey(ReauthProof.Password("correct horse"))
        }

    @Test
    fun `enrollment links and LAN policy`() {
        val e = EnrollLink.parse("uotp://enroll?server=https%3A%2F%2Fotp.example&token=uoe_x")!!
        assertEquals("https://otp.example", e.server)
        assertEquals(EnrollmentPolicy.Choice.Refused, EnrollmentPolicy.choose("https://otp.example.com", "", allowRemote = false))
        assertEquals(
            EnrollmentPolicy.Choice.Use("https://192.168.1.5:8443"),
            EnrollmentPolicy.choose("https://192.168.1.5:8443", "", false),
        )
        assertEquals(
            EnrollmentPolicy.Choice.Use("https://otp.lan"),
            EnrollmentPolicy.choose("https://otp.example.com", "https://otp.lan", false),
        )
        // Cleartext is refused early with its own answer, except for debuggable builds.
        assertEquals(EnrollmentPolicy.Choice.InsecureUrl, EnrollmentPolicy.choose("http://192.168.1.5:8080", "", false))
        assertEquals(EnrollmentPolicy.Choice.InsecureUrl, EnrollmentPolicy.choose("https://otp.example.com", "http://10.0.0.2", false))
        assertEquals(
            EnrollmentPolicy.Choice.Use("http://192.168.1.5:8080"),
            EnrollmentPolicy.choose("http://192.168.1.5:8080", "", false, allowCleartext = true),
        )
        assertTrue(EnrollmentPolicy.isLocal("http://100.101.1.1"))
        for (local in listOf("https://otp.lan", "https://[fd12:3456::1]:8443", "https://[fe80::1]", "https://[::1]", "https://LOCALHOST")) {
            assertTrue(EnrollmentPolicy.isLocal(local), local)
        }
        // A name that starts like a private address, and a user part that looks like one.
        val foreign =
            listOf(
                "https://fdic.example.com",
                "https://192.168.1.5@evil.example",
                "https://10.0.0.1:x@evil.example",
                "https://[2001:db8::1]",
            )
        for (url in foreign) assertFalse(EnrollmentPolicy.isLocal(url), url)
        assertEquals(null, PairLink.parse("uotp://pair?v=2&s=x&p=y&k=z&a=w"))
    }

    @Test
    fun `api errors carry the problem code`(): Unit =
        runBlocking {
            val api = UotpApi(server.url, http, nowSeconds = { server.now })
            val e = assertThrows<ApiException> { runBlocking { api.recoveryKeys("uoe_unknown") } }
            assertEquals("invalid_token", e.code)
            assertEquals("1.2.0", api.serverInfo().apiVersion)
        }

    @Test
    fun `the server says its release, or nothing when it is too old to know the question`(): Unit =
        runBlocking {
            val a = bootstrapped()
            assertEquals("0.10.0", a.engine.serverVersion())
            server.failNext("/otp/v1/version", 404, "not_found")
            assertEquals(null, a.engine.serverVersion())
            server.failNext("/otp/v1/version", 503, "unavailable")
            assertThrows<ApiException> { runBlocking { a.engine.serverVersion() } }
        }

    private fun pairTrusted(): Pair<Device, Device> =
        runBlocking {
            val a = bootstrapped()
            val b = device()
            b.engine.enrollWithRecoveryKey(server.url, server.issueToken(), words, "Phone B")
            b.engine.sync()
            a.engine.confirmDevice(b.store.account()!!.deviceId)
            a.engine.sync()
            a to b
        }

    @Test
    fun `trash on one device and an edit on another meet without a conflict copy`(): Unit =
        runBlocking {
            val (a, b) = pairTrusted()
            val onA = a.store.items().single()
            assertEquals(1, b.store.items().size)
            // A trashes (a state change), B edits the notes (a content change), concurrently.
            a.store.put(onA.copy(trashed = true, trashChanged = 5_000))
            b.store.update(
                b.store
                    .items()
                    .single()
                    .copy(notes = "edited on B"),
            )
            val ra = a.engine.sync()
            val rb = b.engine.sync()
            a.engine.sync()
            b.engine.sync()
            assertEquals(0, (ra as SyncResult.Synced).conflicts)
            assertEquals(0, (rb as SyncResult.Synced).conflicts)
            for (d in listOf(a, b)) {
                val only = d.store.items().single()
                assertTrue(only.trashed)
                assertEquals("edited on B", only.notes)
            }
        }

    @Test
    fun `reorders on two devices converge to one list`(): Unit =
        runBlocking {
            val (a, b) = pairTrusted()
            a.store.add(otp("bob"))
            a.store.add(otp("carol"))
            a.engine.sync()
            b.engine.sync()
            val shown = a.store.items()
            assertEquals(3, shown.size)
            // Different entries are placed on each device at the same time.
            val first = a.store.items().first { it.otp.label == "alice" }
            val last = b.store.items().first { it.otp.label == "carol" }
            a.store.put(first.copy(order = "V", orderChanged = 2_000))
            b.store.put(last.copy(order = "F", orderChanged = 3_000))
            a.engine.sync()
            b.engine.sync()
            a.engine.sync()
            b.engine.sync()

            fun orderOf(d: Device) =
                d.store
                    .items()
                    .sortedWith(ItemOrder.COMPARATOR)
                    .map { it.otp.label }
            assertEquals(orderOf(a), orderOf(b))
            assertEquals(listOf("carol", "alice", "bob"), orderOf(a))
        }
}
