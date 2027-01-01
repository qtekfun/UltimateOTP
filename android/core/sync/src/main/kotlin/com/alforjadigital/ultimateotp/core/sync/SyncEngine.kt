// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.core.sync

import com.alforjadigital.ultimateotp.core.crypto.B64u
import com.alforjadigital.ultimateotp.core.crypto.CryptoException
import com.alforjadigital.ultimateotp.core.crypto.DeviceKeys
import com.alforjadigital.ultimateotp.core.crypto.Ed25519
import com.alforjadigital.ultimateotp.core.crypto.KdfParams
import com.alforjadigital.ultimateotp.core.crypto.PasswordKdf
import com.alforjadigital.ultimateotp.core.crypto.RecoveryKey
import com.alforjadigital.ultimateotp.core.crypto.Sas
import com.alforjadigital.ultimateotp.core.crypto.SealedVaultKey
import com.alforjadigital.ultimateotp.core.crypto.Sodium
import com.alforjadigital.ultimateotp.core.crypto.Srp
import com.alforjadigital.ultimateotp.core.crypto.Statements
import com.alforjadigital.ultimateotp.core.crypto.VaultKeyWraps
import com.alforjadigital.ultimateotp.core.crypto.sha256B64u
import com.alforjadigital.ultimateotp.core.crypto.wipe
import com.alforjadigital.ultimateotp.core.sync.account.ReauthProof
import com.alforjadigital.ultimateotp.core.sync.account.ReauthProver
import com.alforjadigital.ultimateotp.core.sync.api.ApiException
import com.alforjadigital.ultimateotp.core.sync.api.ApproveRequest
import com.alforjadigital.ultimateotp.core.sync.api.CommitRequest
import com.alforjadigital.ultimateotp.core.sync.api.Device
import com.alforjadigital.ultimateotp.core.sync.api.DeviceKeyInput
import com.alforjadigital.ultimateotp.core.sync.api.DeviceList
import com.alforjadigital.ultimateotp.core.sync.api.EnrollRequest
import com.alforjadigital.ultimateotp.core.sync.api.EnrollResponse
import com.alforjadigital.ultimateotp.core.sync.api.HeadInput
import com.alforjadigital.ultimateotp.core.sync.api.JoinRequest
import com.alforjadigital.ultimateotp.core.sync.api.KeyBundleDto
import com.alforjadigital.ultimateotp.core.sync.api.NewDevice
import com.alforjadigital.ultimateotp.core.sync.api.PairingDevice
import com.alforjadigital.ultimateotp.core.sync.api.PairingResult
import com.alforjadigital.ultimateotp.core.sync.api.PutKeysRequest
import com.alforjadigital.ultimateotp.core.sync.api.RotateRequest
import com.alforjadigital.ultimateotp.core.sync.api.SessionInfo
import com.alforjadigital.ultimateotp.core.sync.api.Signer
import com.alforjadigital.ultimateotp.core.sync.api.SignupRequest
import com.alforjadigital.ultimateotp.core.sync.api.SrpAttributes
import com.alforjadigital.ultimateotp.core.sync.api.SrpLoginResponse
import com.alforjadigital.ultimateotp.core.sync.api.SrpSessionRequest
import com.alforjadigital.ultimateotp.core.sync.api.SrpSetupDto
import com.alforjadigital.ultimateotp.core.sync.api.SrpVerifyRequest
import com.alforjadigital.ultimateotp.core.sync.api.UotpApi
import com.alforjadigital.ultimateotp.core.sync.api.Upsert
import com.alforjadigital.ultimateotp.core.sync.api.VaultChanges
import com.alforjadigital.ultimateotp.core.sync.api.VaultHead
import com.alforjadigital.ultimateotp.core.sync.model.ItemRow
import com.alforjadigital.ultimateotp.core.sync.model.Merge
import com.alforjadigital.ultimateotp.core.sync.model.VaultCipher
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.UUID

/** Outcome of one sync round. */
sealed interface SyncResult {
    data class Synced(
        val version: Long,
        val committed: Int,
        val conflicts: Int,
    ) : SyncResult

    /** The server's state failed verification (rollback, unknown signer, wrong manifest). Local data kept. */
    data class Rejected(
        val reason: String,
    ) : SyncResult

    /** This device was revoked; the account was forgotten, items kept locally. */
    data object Revoked : SyncResult

    /** A rotation was not started: the user has to confirm or revoke these devices first. */
    data class DevicesToConfirm(
        val labels: List<String>,
    ) : SyncResult

    data object NoAccount : SyncResult
}

/** The server state could not be trusted (crypto-format.md §7). */
class HeadRejectedException(
    reason: String,
) : Exception(reason)

/** What the joining device shows while it waits for approval. Its keys stay in memory until [SyncEngine.adoptPairing]. */
class JoinedPairing internal constructor(
    val link: PairLink,
    val deviceId: String,
    val sasWords: List<String>,
    internal val keys: DeviceKeys,
)

/** A device of the account as the UI shows it. */
data class DeviceView(
    val deviceId: String,
    val label: String,
    val trusted: Boolean,
    val revoked: Boolean,
    val isThisDevice: Boolean,
    /** Six words made from the device's own keys: that device shows the same ones for itself. */
    val words: List<String> = emptyList(),
    /** The key the words were made from: the one that [SyncEngine.trustDevice] confirms. */
    val kem: String = "",
)

/**
 * The client side of sync (design.md §4.4, crypto-format.md §5-§8): account bootstrap, enrollment
 * with the password or recovery key, pairing, pull with head verification and per-item merge,
 * optimistic commits, device trust, revocation and key rotation.
 */
@Suppress("TooManyFunctions", "LargeClass")
class SyncEngine(
    private val store: SyncStore,
    private val apiFor: (String) -> UotpApi,
    private val kdfLadder: () -> List<Pair<Long, Long>> = { PasswordKdf.SENSITIVE_LADDER },
) {
    private val mutex = Mutex()

    private fun signer(account: AccountState) = Signer(store.deviceKeys(), account.deviceId)

    // ---- account bootstrap and enrollment ----------------------------------------------------

    /**
     * The keys of a new account, made on this device before anything is sent: this offline
     * vault's key wrapped for a new recovery key and, when there is a password, its SRP login
     * record (crypto-format.md §4, §4.4). The password never opens anything the server holds.
     */
    class NewAccountKeys internal constructor(
        val bundle: KeyBundleDto,
        /** The 24-word recovery key (decision 10), to show once. */
        val recoveryWords: List<String>,
    )

    /** Fails now if the store would refuse to save keys (see [SyncStore.ensureWritable]). */
    suspend fun preflight() = store.ensureWritable()

    /** Wraps this offline vault's key for a new account (slow with a password: Argon2id). */
    fun newAccountKeys(password: String?): NewAccountKeys {
        val login = password?.let { newLogin(it) }
        val vk = store.vaultKey()
        val rk = RecoveryKey.generate()
        try {
            val wrap = VaultKeyWraps.forRecovery(vk, FIRST_EPOCH, rk)
            return NewAccountKeys(KeyBundleDto(login?.kdf, wrap, login?.srp), RecoveryKey.toWords(rk))
        } finally {
            vk.wipe()
            rk.wipe()
        }
    }

    private class NewLogin(
        val kdf: String,
        val srp: SrpSetupDto,
    )

    /** The login record of a new password (crypto-format.md §4.4): Argon2id parameters and SRP verifier. */
    private fun newLogin(password: String): NewLogin {
        val (params, kek) = PasswordKdf.deriveNew(password, kdfLadder())
        try {
            val srp = Srp.setup(kek)
            return NewLogin(
                B64u.encode(params.encode()),
                SrpSetupDto(srp.srpUserId, B64u.encode(srp.salt), B64u.encode(srp.verifier)),
            )
        } finally {
            kek.wipe()
        }
    }

    /**
     * First device of a new account: turns this offline vault into the account's vault. Its vault
     * key becomes epoch 1, wrapped for a new recovery key; [password], if any, is only for logging in.
     * @return the 24 recovery words, to show once.
     */
    suspend fun bootstrap(
        serverUrl: String,
        token: String,
        password: String?,
        label: String,
        emailCode: String? = null,
    ): List<String> =
        mutex.withLock {
            store.ensureWritable()
            val api = apiFor(serverUrl)
            val created = newAccountKeys(password)
            val keys = DeviceKeys.generate()
            store.ensureWritable() // again: the key derivation above took seconds
            val request =
                EnrollRequest(keys.ed25519PublicB64u, keys.kemPublicB64u, label, created.bundle, api.appVersion, emailCode)
            val response = api.enroll(token, Signer(keys, UotpApi.PENDING), request)
            adoptNewAccount(api, serverUrl, keys, response, label)
            created.recoveryWords
        }

    /**
     * Public sign-up (`POST /otp/v1/signup`, contract 1.1.0, like Ente Auth): creates the account
     * from this offline vault with [created] (made by [newAccountKeys] with a password) and
     * registers this device, proving possession of its new key (`X-UOTP-Device: pending`).
     * Local items stay pending; the next [sync] uploads them as the initial vault.
     */
    suspend fun signup(
        serverUrl: String,
        email: String,
        emailCode: String?,
        created: NewAccountKeys,
        label: String,
    ) = mutex.withLock {
        check(store.account() == null) { "this device already has an account" }
        requireNotNull(created.bundle.srp) { "sign-up needs a password" }
        // The server answers 201 once; a local failure after that would orphan the account.
        store.ensureWritable()
        val api = apiFor(serverUrl)
        val keys = DeviceKeys.generate()
        val request =
            SignupRequest(
                email = email,
                emailCode = emailCode,
                device = NewDevice(keys.ed25519PublicB64u, keys.kemPublicB64u, label, api.appVersion),
                keys = created.bundle,
            )
        val response = api.signup(Signer(keys, UotpApi.PENDING), request)
        adoptNewAccount(api, serverUrl, keys, response, label)
    }

    /** Bootstrap and sign-up: this device's keys and this vault's key become the account's (epoch 1). */
    private suspend fun adoptNewAccount(
        api: UotpApi,
        serverUrl: String,
        keys: DeviceKeys,
        response: EnrollResponse,
        label: String,
    ) {
        store.saveDeviceKeys(keys)
        val account =
            AccountState(
                serverUrl = serverUrl,
                accountId = response.accountId,
                deviceId = response.device.deviceId,
                label = label,
                keyEpoch = FIRST_EPOCH,
                devicesRevision = response.head.devicesRevision,
                pinned = listOf(PinnedDevice(response.device.deviceId, keys.ed25519PublicB64u, label, kem = keys.kemPublicB64u)),
                clockOffset = api.clockOffset,
            )
        val vk = store.vaultKey()
        try {
            store.installVaultKey(vk, FIRST_EPOCH, response.accountId, account)
        } finally {
            vk.wipe()
        }
    }

    /** New or reinstalled device without another device at hand: enrollment token and the 24 words. */
    suspend fun enrollWithRecoveryKey(
        serverUrl: String,
        token: String,
        words: String,
        label: String,
    ) = mutex.withLock {
        store.ensureWritable()
        val api = apiFor(serverUrl)
        val wraps = api.recoveryKeys(token)
        val vk = openWithWords(words, wraps.recoveryWrap, wraps.keyEpoch)
        try {
            val keys = DeviceKeys.generate()
            val request = EnrollRequest(keys.ed25519PublicB64u, keys.kemPublicB64u, label)
            val response = api.enroll(token, Signer(keys, UotpApi.PENDING), request)
            adoptExistingAccount(
                api,
                keys,
                vk,
                AccountState(
                    serverUrl = serverUrl,
                    accountId = response.accountId,
                    deviceId = response.device.deviceId,
                    label = label,
                    keyEpoch = wraps.keyEpoch,
                    keysRevision = wraps.keysRevision,
                ),
            )
        } finally {
            vk.wipe()
        }
    }

    /** This device was registered without another one vouching for it: takes [vk] and the device list it finds. */
    private suspend fun adoptExistingAccount(
        api: UotpApi,
        keys: DeviceKeys,
        vk: ByteArray,
        account: AccountState,
    ) {
        store.saveDeviceKeys(keys)
        // Trust on first use (crypto-format.md §5.2): what the listed devices commit is accepted, but
        // none of them has a confirmed key, so none gets a new vault key before the user confirms it.
        val devices = api.devices(Signer(keys, account.deviceId)).devices
        val pinned =
            devices.filter { it.revokedAt == null }.map {
                PinnedDevice(it.deviceId, it.ed25519, it.label, kem = keys.kemPublicB64u.takeIf { _ -> it.deviceId == account.deviceId })
            }
        store.installVaultKey(vk, account.keyEpoch, account.accountId, account.copy(pinned = pinned, clockOffset = api.clockOffset))
    }

    /**
     * The vault key inside [recoveryWrap].
     * @throws CryptoException.AuthenticationFailed for words that are mistyped or not this account's.
     */
    private fun openWithWords(
        words: String,
        recoveryWrap: String,
        keyEpoch: Long,
    ): ByteArray {
        val rk = recoveryKeyOf(words)
        try {
            return VaultKeyWraps.openWithRecoveryKey(rk, recoveryWrap, keyEpoch)
        } finally {
            rk.wipe()
        }
    }

    private fun recoveryKeyOf(words: String): ByteArray =
        try {
            RecoveryKey.fromWords(words)
        } catch (e: IllegalArgumentException) {
            throw CryptoException.AuthenticationFailed("wrong recovery key", e)
        } catch (e: CryptoException.InvalidFormat) {
            throw CryptoException.AuthenticationFailed("mistyped recovery key", e)
        }

    /** What `/srp/session` returned, plus our private ephemeral (memory only). */
    class SrpHandshake(
        val email: String,
        val attributes: SrpAttributes,
        val sessionId: String,
        val serverB: ByteArray,
        val privateA: ByteArray,
    )

    /** Login step 4 (contract 1.1.0): starts an SRP session; checks the emailed code if one is required. */
    suspend fun startSrp(
        serverUrl: String,
        email: String,
        attributes: SrpAttributes,
        emailCode: String?,
    ): SrpHandshake {
        val privateA = Sodium.random(SRP_PRIVATE_BYTES)
        val session = Srp.start(ByteArray(KEY_BYTES), attributes.srpUserId, B64u.decode(attributes.srpSalt), privateA = privateA)
        val started = apiFor(serverUrl).srpSession(SrpSessionRequest(email, B64u.encode(session.publicA), emailCode?.ifBlank { null }))
        return SrpHandshake(email, attributes, started.sessionId, B64u.decode(started.srpB), privateA)
    }

    /** Logged in with the password, and still without the vault key: [finishLogin] opens it. Memory only. */
    class PendingLogin internal constructor(
        internal val serverUrl: String,
        internal val keys: DeviceKeys,
        internal val login: SrpLoginResponse,
        internal val label: String,
    )

    /**
     * Login step 5: proves the password, checks the server's proof and registers this device. The
     * password opens nothing: the vault key comes with [finishLogin].
     * @throws CryptoException.AuthenticationFailed for a wrong password.
     */
    suspend fun completeSrp(
        serverUrl: String,
        handshake: SrpHandshake,
        password: String,
        label: String,
    ): PendingLogin =
        mutex.withLock {
            val api = apiFor(serverUrl)
            val params = KdfParams.decode(B64u.decode(handshake.attributes.passwordKdf)).checkReaderLimits()
            val kek = PasswordKdf.derive(password, params)
            try {
                val session =
                    Srp.start(
                        kek,
                        handshake.attributes.srpUserId,
                        B64u.decode(handshake.attributes.srpSalt),
                        privateA = handshake.privateA,
                    )
                val m1 = session.proof(handshake.serverB)
                // After the slow key derivation, right before the request that registers this device.
                store.ensureWritable()
                val keys = DeviceKeys.generate()
                val login =
                    try {
                        api.srpVerify(
                            Signer(keys, UotpApi.PENDING),
                            SrpVerifyRequest(
                                handshake.sessionId,
                                B64u.encode(m1),
                                NewDevice(keys.ed25519PublicB64u, keys.kemPublicB64u, label, api.appVersion),
                            ),
                        )
                    } catch (e: ApiException) {
                        if (e.code == "srp_failed") throw CryptoException.AuthenticationFailed("wrong password")
                        throw e
                    }
                if (!session.verifyServer(B64u.decode(login.srpM2))) reject("the server did not prove it knows the verifier")
                PendingLogin(serverUrl, keys, login, label)
            } finally {
                kek.wipe()
            }
        }

    /**
     * Login step 6: opens the vault key with the 24 [words] and adopts the account. May be repeated
     * with the same [pending] after a typo or a lost connection.
     * @throws CryptoException.AuthenticationFailed for wrong words.
     */
    suspend fun finishLogin(
        pending: PendingLogin,
        words: String,
    ) = mutex.withLock {
        val attributes = pending.login.keys
        val vk = openWithWords(words, attributes.recoveryWrap, attributes.keyEpoch)
        try {
            store.ensureWritable()
            adoptExistingAccount(
                apiFor(pending.serverUrl),
                pending.keys,
                vk,
                AccountState(
                    serverUrl = pending.serverUrl,
                    accountId = pending.login.accountId,
                    deviceId = pending.login.device.deviceId,
                    label = pending.label,
                    keyEpoch = attributes.keyEpoch,
                    keysRevision = attributes.keysRevision,
                ),
            )
        } finally {
            vk.wipe()
        }
    }

    /** Emails a code to the account's own address: the proof for [changePassword] and [newRecoveryKey] without the password. */
    suspend fun requestReauthCode() {
        val account = requireAccount()
        api(account).reauthEmailCode(signer(account))
    }

    /**
     * Sets a new master password (`PUT /otp/v1/account/keys`): a new SRP record and nothing else.
     * [proof] is the current password or, when it is forgotten, the emailed code.
     */
    suspend fun changePassword(
        newPassword: String,
        proof: ReauthProof,
    ) = mutex.withLock {
        val account = requireAccount()
        val login = newLogin(newPassword)
        putKeys(account, proof) { it.copy(passwordKdf = login.kdf, srp = login.srp) }
    }

    /**
     * Makes a new 24-word recovery key (`PUT /otp/v1/account/keys`) and returns its words. The old words
     * stop working; the vault key and the password stay.
     */
    suspend fun newRecoveryKey(proof: ReauthProof): List<String> =
        mutex.withLock {
            val account = requireAccount()
            val vk = store.vaultKey()
            val recoveryKey = RecoveryKey.generate()
            try {
                val wrap = VaultKeyWraps.forRecovery(vk, account.keyEpoch, recoveryKey)
                putKeys(account, proof) { it.copy(recoveryWrap = wrap) }
                RecoveryKey.toWords(recoveryKey)
            } finally {
                vk.wipe()
                recoveryKey.wipe()
            }
        }

    /** @throws CryptoException.AuthenticationFailed when the server refuses the password or the code. */
    private suspend fun putKeys(
        account: AccountState,
        proof: ReauthProof,
        change: (PutKeysRequest) -> PutKeysRequest,
    ) {
        val api = api(account)
        val revision = api.accountKeys(signer(account)).keysRevision
        val updated =
            proved {
                val reauth = ReauthProver(api, signer(account)).prove(proof)
                // The epoch is this device's: after a rotation it has not seen yet, the server refuses.
                api.putAccountKeys(signer(account), change(PutKeysRequest(revision, account.keyEpoch, reauth = reauth)))
            }
        store.apply(emptyList(), emptyList(), account.copy(keysRevision = updated.keysRevision))
    }

    /** Runs [block], which carries a proof, and tells a refused proof apart from the other problems. */
    private suspend fun <T> proved(block: suspend () -> T): T =
        try {
            block()
        } catch (e: ApiException) {
            if (e.code in WRONG_PROOF) throw CryptoException.AuthenticationFailed("wrong password or code")
            throw e
        }

    /** The release the account's server runs; null when it is older than the question (before 0.10.0). */
    suspend fun serverVersion(): String? {
        val account = requireAccount()
        return try {
            api(account).serverVersion(signer(account)).version
        } catch (e: ApiException) {
            if (e.status == NOT_FOUND) null else throw e
        }
    }

    /** Session metadata for the "Active sessions" screen (decision 9). */
    suspend fun sessions(): List<SessionInfo> {
        val account = requireAccount()
        return api(account).sessions(signer(account)).sessions
    }

    // ---- pairing ------------------------------------------------------------------------------

    /** Existing device: opens a pairing session; show [PairLink.format] as a QR code. */
    suspend fun startPairing(): PairLink {
        val account = requireAccount()
        val api = api(account)
        val created = api.createPairing(signer(account))
        val keys = store.deviceKeys()
        return PairLink(api.baseUrl, created.pairingId, created.secret, keys.ed25519PublicB64u, sha256B64u(keys.kemPublic))
    }

    /** Existing device: the joined device and the six words to compare, or null while nobody joined. */
    suspend fun pairingCandidate(pairingId: String): Pair<PairingDevice, List<String>>? {
        val account = requireAccount()
        val pairing = api(account).pairing(signer(account), pairingId)
        val device = pairing.device ?: return null
        val words = Sas.words(store.deviceKeys().ed25519Public, B64u.decode(device.ed25519), B64u.decode(device.kem))
        return device to words
    }

    /** Existing device, after the user saw matching words: certify the device and seal the vault key to it. */
    suspend fun approvePairing(
        pairingId: String,
        device: PairingDevice,
    ) = mutex.withLock {
        val account = requireAccount()
        val keys = store.deviceKeys()
        val certificate = keys.signB64u(Statements.device(account.accountId, device.deviceId, device.ed25519, device.kem))
        val vk = store.vaultKey()
        val sealed = SealedVaultKey.seal(vk, account.keyEpoch, account.accountId, B64u.decode(device.kem))
        vk.wipe()
        val sealSignature = keys.signB64u(Statements.seal(account.accountId, account.keyEpoch, device.deviceId, sealed))
        api(account).approve(signer(account), pairingId, ApproveRequest(device.deviceId, certificate, B64u.encode(sealed), sealSignature))
        store.apply(
            emptyList(),
            emptyList(),
            account.copy(
                pinned =
                    account.pinned + PinnedDevice(device.deviceId, device.ed25519, device.label, kem = device.kem),
            ),
        )
    }

    suspend fun rejectPairing(pairingId: String) {
        val account = requireAccount()
        api(account).reject(signer(account), pairingId)
    }

    /**
     * New device: joins the session of [link]; show the returned words. Nothing is stored yet, and
     * a device that already has an account cannot join another one.
     */
    suspend fun joinPairing(
        link: PairLink,
        label: String,
    ): JoinedPairing {
        check(store.account() == null) { "this device already has an account" }
        store.ensureWritable()
        val keys = DeviceKeys.generate()
        val joined =
            apiFor(link.server).join(
                link.secret,
                Signer(keys, UotpApi.PENDING),
                link.pairingId,
                JoinRequest(keys.ed25519PublicB64u, keys.kemPublicB64u, label),
            )
        val words = Sas.words(B64u.decode(link.approverEd25519), keys.ed25519Public, keys.kemPublic)
        return JoinedPairing(link, joined.deviceId, words, keys)
    }

    /**
     * New device: polls until the session is decided. Nothing is adopted here: the user has to
     * confirm the words first, then [adoptPairing] takes the answer.
     * @return the approval, or null if it was rejected or expired.
     */
    suspend fun awaitPairing(
        joined: JoinedPairing,
        pollMillis: Long = POLL_MS,
    ): PairingResult? {
        val keys = joined.keys
        val api = apiFor(joined.link.server)
        while (true) {
            val result = api.pairingResult(joined.link.secret, Signer(keys, joined.deviceId), joined.link.pairingId)
            when (result.status) {
                "approved" -> {
                    return result
                }

                "rejected", "expired" -> {
                    return null
                }

                else -> {
                    delay(pollMillis)
                }
            }
        }
    }

    /**
     * New device, after the user confirmed that both screens show the same words: verifies the
     * approver against the QR key, the certificate and the seal signature, then adopts the vault key.
     */
    suspend fun adoptPairing(
        joined: JoinedPairing,
        label: String,
        result: PairingResult,
    ) = mutex.withLock {
        check(store.account() == null) { "this device already has an account" }
        store.ensureWritable()
        val keys = joined.keys
        val approverKey = result.approver.ed25519
        if (approverKey != joined.link.approverEd25519) reject("approver key differs from the QR code")
        val cert = Statements.device(result.accountId, joined.deviceId, keys.ed25519PublicB64u, keys.kemPublicB64u)
        val sealed = requireNotNull(result.deviceKey) { "approved without a sealed key" }
        val sealedBytes = B64u.decode(sealed.sealedVaultKey)
        val sealMessage = Statements.seal(result.accountId, sealed.keyEpoch, joined.deviceId, sealedBytes)
        if (!Ed25519.verifyB64u(approverKey, cert, result.deviceSignature.orEmpty()) ||
            !Ed25519.verifyB64u(approverKey, sealMessage, sealed.sealSignature)
        ) {
            reject("pairing signatures do not verify")
        }
        val vk = SealedVaultKey.open(keys, sealedBytes, sealed.keyEpoch, result.accountId)
        val account =
            AccountState(
                serverUrl = joined.link.server,
                accountId = result.accountId,
                deviceId = joined.deviceId,
                label = label,
                keyEpoch = sealed.keyEpoch,
                pinned =
                    listOf(
                        PinnedDevice(joined.deviceId, keys.ed25519PublicB64u, label, kem = keys.kemPublicB64u),
                        PinnedDevice(result.approver.deviceId, approverKey, kem = approverKem(joined, result)),
                    ),
            )
        store.saveDeviceKeys(keys)
        store.installVaultKey(vk, sealed.keyEpoch, result.accountId, account)
        vk.wipe()
    }

    /** The approver's own receiving key, if the server's copy is the one the QR code vouches for. */
    private suspend fun approverKem(
        joined: JoinedPairing,
        result: PairingResult,
    ): String? {
        if (joined.link.approverKemSha256 == null) return null
        val devices = apiFor(joined.link.server).devices(Signer(joined.keys, joined.deviceId)).devices
        val kem = devices.firstOrNull { it.deviceId == result.approver.deviceId }?.kem
        return kem?.takeIf { sha256B64u(B64u.decode(it)) == joined.link.approverKemSha256 }
    }

    // ---- sync ---------------------------------------------------------------------------------

    /** Pull, verify, merge, then commit local changes (retrying on `409`). */
    suspend fun sync(): SyncResult =
        mutex.withLock {
            val start = store.account() ?: return@withLock SyncResult.NoAccount
            try {
                var conflicts = pull(start)
                var committed = 0
                repeat(MAX_COMMIT_ATTEMPTS) {
                    when (val outcome = push(requireAccount())) {
                        is Push.Done -> {
                            committed = outcome.count
                            return@withLock SyncResult.Synced(requireAccount().acceptedVersion, committed, conflicts)
                        }

                        Push.Conflict -> {
                            conflicts += pull(requireAccount())
                        }
                    }
                }
                SyncResult.Synced(requireAccount().acceptedVersion, committed, conflicts)
            } catch (e: HeadRejectedException) {
                SyncResult.Rejected(e.message.orEmpty())
            } catch (e: ApiException) {
                if (e.code == "device_revoked") {
                    store.leaveAccount()
                    SyncResult.Revoked
                } else {
                    throw e
                }
            }
        }

    /** @return the number of edit/edit conflicts that produced a copy. */
    private suspend fun pull(account: AccountState): Int {
        val api = api(account)
        val changes = api.vault(signer(account), account.acceptedVersion)
        var current = account
        val rotated = if (changes.head.keyEpoch != current.keyEpoch) rotatedKey(changes.head, current, api) else null
        if (rotated != null) current = rotated.account
        var rows = store.rows().associateBy { it.id }
        // The server's view after the changes, before merging local edits.
        val server = rows.mapValues { it.value }.toMutableMap()
        for (item in changes.items) {
            val id = UUID.fromString(item.itemId)
            val blob = item.blob?.let(B64u::decode)
            val base = server[id] ?: ItemRow(id, 0, null, false, null, false, false)
            server[id] =
                base.copy(serverVersion = item.version, serverBlob = if (item.deleted) null else blob, serverDeleted = item.deleted)
        }
        // A full answer lists every live item: one we hold that is missing is gone (its tombstone
        // was compacted away), whether or not the server still sends the tombstone.
        val vanished = vanishedIds(changes, rows.values)
        vanished.forEach { server[it] = server.getValue(it).copy(serverBlob = null, serverDeleted = true) }
        current = verifyHead(changes.head, server.values, current, api)
        if (rotated != null) {
            // Only now, with the head that the rotation signed verified, does the new key replace ours.
            current = current.copy(keyEpoch = changes.head.keyEpoch, keysRevision = rotated.keysRevision)
            store.installVaultKey(rotated.vaultKey, current.keyEpoch, current.accountId, current.copy(acceptedManifest = null))
            rotated.vaultKey.wipe()
            rows = store.rows().associateBy { it.id } // pending items are now under the new key
        }
        val cipher = store.cipher()
        var conflicts = 0
        val upserts = mutableListOf<ItemRow>()
        for (id in changes.items.map { UUID.fromString(it.itemId) } + vanished) {
            val next = server.getValue(id)
            val local = rows[id]
            if (local == null || !local.dirty) {
                upserts += next.copy(localBlob = null, localDeleted = false, dirty = false)
                continue
            }
            val (rows2, copies) = mergeLocal(local, next, cipher)
            upserts += rows2
            conflicts += copies
        }
        val accepted =
            current.copy(
                acceptedVersion = changes.head.version,
                rotationRequired = changes.head.rotationRequired,
                devicesRevision = changes.head.devicesRevision,
            )
        store.apply(upserts, emptyList(), accepted)
        return conflicts
    }

    /** Merges one pending local change with the server's new state of the item: the rows to store, and the copies made. */
    private fun mergeLocal(
        local: ItemRow,
        next: ItemRow,
        cipher: VaultCipher,
    ): Pair<List<ItemRow>, Int> {
        val mine = if (local.localDeleted) null else local.localBlob?.let { cipher.open(local.id, it) }
        val merged = Merge.resolve(mine, cipher.committed(next), base = cipher.committed(local))
        val row =
            if (merged.dirty && merged.item != null) {
                next.copy(localBlob = cipher.seal(merged.item), localDeleted = false, dirty = true)
            } else {
                next.copy(localBlob = null, localDeleted = false, dirty = false)
            }
        val copy = merged.conflictCopy?.let { ItemRow.pending(it.id, cipher.seal(it)) }
        return listOfNotNull(row, copy) to (if (copy != null) 1 else 0)
    }

    /** On a `full` answer: the live items we hold that the server no longer lists. */
    private fun vanishedIds(
        changes: VaultChanges,
        rows: Collection<ItemRow>,
    ): List<UUID> {
        if (!changes.full) return emptyList()
        val listed = changes.items.mapTo(mutableSetOf()) { UUID.fromString(it.itemId) }
        return rows.filter { it.serverLive && it.id !in listed }.map { it.id }
    }

    /** crypto-format.md §7: pinned signer, signature, manifest, no rollback. */
    private suspend fun verifyHead(
        head: VaultHead,
        server: Collection<ItemRow>,
        account: AccountState,
        api: UotpApi,
    ): AccountState {
        if (head.accountId != account.accountId) reject("head of another account")
        if (head.version <
            account.acceptedVersion
        ) {
            reject("rollback: version ${head.version} < ${account.acceptedVersion}")
        }
        val live = server.filter { it.serverLive }
        if (head.version == 0L) {
            if (account.acceptedVersion != 0L || live.isNotEmpty()) reject("unsigned head")
            return account
        }
        val signedBy = head.signedBy ?: reject("unsigned head")
        var current = account
        if (current.pinnedKey(signedBy) == null) current = refreshDevices(current, api)
        val key = current.pinnedKey(signedBy) ?: reject("head signed by an untrusted device")
        val manifest = Statements.manifest(live.map { Statements.ManifestEntry(it.id.toString(), it.serverVersion, it.serverBlob!!) })
        val message = Statements.head(head.accountId, head.version, head.keyEpoch, signedBy, manifest)
        if (!Ed25519.verifyB64u(key, message, head.signature.orEmpty())) reject("bad head signature or manifest")
        val digest = sha256B64u(manifest)
        if (head.version == account.acceptedVersion && account.acceptedManifest != null && account.acceptedManifest != digest) {
            reject("version ${head.version} came back with other contents")
        }
        return current.copy(acceptedManifest = digest)
    }

    private sealed interface Push {
        data class Done(
            val count: Int,
        ) : Push

        data object Conflict : Push
    }

    @Suppress("LongMethod", "ReturnCount") // One commit: build, sign, send, record.
    private suspend fun push(account: AccountState): Push {
        val rows = store.rows()
        val dirty = rows.filter { it.dirty }
        // Deleted before ever reaching the server: nothing to commit.
        val localOnlyDeletes = dirty.filter { it.localDeleted && !it.onServer }.map { it.id }
        if (localOnlyDeletes.isNotEmpty()) store.apply(emptyList(), localOnlyDeletes, null)
        val toSend = dirty.filterNot { it.id in localOnlyDeletes }
        if (toSend.isEmpty()) return Push.Done(0)
        val cipher = store.cipher()
        val version = account.acceptedVersion + 1
        val upserted =
            toSend
                .filter { !it.localDeleted && it.localBlob != null }
                .associate { it.id to cipher.seal(cipher.open(it.id, it.localBlob!!), version) }
        val deleted = toSend.filter { it.localDeleted }.map { it.id }
        val manifest =
            Statements.manifest(
                rows
                    .filter { it.serverLive && it.id !in upserted && it.id !in deleted }
                    .map { Statements.ManifestEntry(it.id.toString(), it.serverVersion, it.serverBlob!!) } +
                    upserted.map { (id, blob) -> Statements.ManifestEntry(id.toString(), version, blob) },
            )
        val keys = store.deviceKeys()
        val signature = keys.signB64u(Statements.head(account.accountId, version, account.keyEpoch, account.deviceId, manifest))
        val request =
            CommitRequest(
                baseVersion = account.acceptedVersion,
                keyEpoch = account.keyEpoch,
                head = HeadInput(version, signature),
                upserts = upserted.map { (id, blob) -> Upsert(id.toString(), B64u.encode(blob)) },
                deletes = deleted.map(UUID::toString),
            )
        try {
            api(account).commit(signer(account), request)
        } catch (e: ApiException) {
            if (e.code == "version_conflict" || e.code == "key_epoch_conflict") return Push.Conflict
            throw e
        }
        val committed = toSend.associateBy { it.id }
        val updates =
            upserted.map { (id, blob) ->
                committed
                    .getValue(
                        id,
                    ).copy(serverVersion = version, serverBlob = blob, serverDeleted = false, localBlob = null, dirty = false)
            } +
                deleted.map { id ->
                    committed
                        .getValue(
                            id,
                        ).copy(
                            serverVersion = version,
                            serverBlob = null,
                            serverDeleted = true,
                            localBlob = null,
                            localDeleted = false,
                            dirty = false,
                        )
                }
        store.apply(updates, emptyList(), account.copy(acceptedVersion = version, acceptedManifest = sha256B64u(manifest)))
        return Push.Done(toSend.size)
    }

    /**
     * Decision 12: after the server was restored from an old backup its head is older than ours
     * and every pull is refused. This re-seeds it: our accepted state is forgotten and every item
     * we hold is committed again on top of whatever the server now has.
     */
    suspend fun uploadLocalCopy(): SyncResult {
        mutex.withLock {
            val account = requireAccount()
            val cipher = store.cipher()
            val rows =
                store.rows().mapNotNull { row ->
                    val item = cipher.effective(row) ?: return@mapNotNull null
                    ItemRow.pending(row.id, cipher.seal(item))
                }
            val ids = store.rows().map { it.id }
            store.apply(emptyList(), ids, null)
            store.apply(rows, emptyList(), account.copy(acceptedVersion = 0, acceptedManifest = null))
        }
        return sync()
    }

    // ---- devices, revocation, rotation -------------------------------------------------------

    /**
     * Re-reads the device list. A device certified by a confirmed one is confirmed too; one certified
     * by a device that is only trusted is trusted, no more; the rest are listed until the user confirms
     * them. A revocation is final.
     */
    private suspend fun refreshDevices(
        account: AccountState,
        api: UotpApi = api(account),
    ): AccountState = account.withDevices(api.devices(signer(account))).also { store.apply(emptyList(), emptyList(), it) }

    private fun AccountState.withDevices(list: DeviceList): AccountState {
        val own = store.deviceKeys().kemPublicB64u
        val known = pinned.associateBy { it.deviceId }.toMutableMap()
        known[deviceId]?.let { known[deviceId] = it.copy(kem = own) }
        do {
            var changed = false
            for (d in list.devices) {
                val before = known[d.deviceId]
                val start = before ?: PinnedDevice(d.deviceId, d.ed25519, d.label, trusted = false)
                val after = certified(start, d, d.addedBy?.let(known::get)).let { it.copy(revoked = it.revoked || d.revokedAt != null) }
                if (after != before) {
                    known[d.deviceId] = after
                    changed = true
                }
            }
        } while (changed)
        return copy(pinned = known.values.toList(), devicesRevision = list.devicesRevision)
    }

    /** [device] after reading its certificate in [listed], made by [voucher] (crypto-format.md §5.2). */
    private fun AccountState.certified(
        device: PinnedDevice,
        listed: Device,
        voucher: PinnedDevice?,
    ): PinnedDevice {
        val settled = device.kem != null || device.dropped || device.revoked || device.ed25519 != listed.ed25519
        val by = voucher?.takeIf { it.trusted && !it.revoked && !settled } ?: return device
        val statement = Statements.device(accountId, listed.deviceId, listed.ed25519, listed.kem)
        val valid = Ed25519.verifyB64u(by.ed25519, statement, listed.addedBySignature.orEmpty())
        return if (valid) device.copy(trusted = true, kem = listed.kem.takeIf { by.kem != null }) else device
    }

    /** The "Active sessions" list (decision 9). */
    suspend fun devices(): List<DeviceView> =
        mutex.withLock {
            val before = requireAccount()
            val list = api(before).devices(signer(before))
            val account = before.withDevices(list)
            store.apply(emptyList(), emptyList(), account)
            account.pinned.map { d ->
                val kem = d.kem ?: list.devices.firstOrNull { it.deviceId == d.deviceId && it.ed25519 == d.ed25519 }?.kem
                DeviceView(
                    deviceId = d.deviceId,
                    label = d.label,
                    trusted = d.trusted && d.kem != null,
                    revoked = d.revoked,
                    isThisDevice = d.deviceId == account.deviceId,
                    words = kem?.let { Sas.deviceWords(B64u.decode(d.ed25519), B64u.decode(it)) }.orEmpty(),
                    kem = kem.orEmpty(),
                )
            }
        }

    /** The user confirmed on this device that [view], with the words it showed, is theirs. */
    suspend fun trustDevice(view: DeviceView) =
        mutex.withLock {
            require(view.kem.isNotEmpty()) { "no key to confirm" }
            val account = requireAccount()
            val pinned =
                account.pinned.map {
                    if (it.deviceId == view.deviceId && !it.revoked) it.copy(trusted = true, kem = view.kem, dropped = false) else it
                }
            store.apply(emptyList(), emptyList(), account.copy(pinned = pinned))
        }

    suspend fun revoke(deviceId: String) =
        mutex.withLock {
            val account = requireAccount()
            api(account).revoke(signer(account), deviceId)
            refreshDevices(account)
        }

    /**
     * After a revocation (crypto-format.md §8): new vault key for every remaining device, and for
     * the recovery key, which is why it needs the 24 words. It goes only to devices whose key is
     * confirmed on this one, never to a key that the server merely lists.
     * @param proof the password or the emailed code; null only for an account that has neither.
     * @throws CryptoException.AuthenticationFailed for wrong words or proof, before anything changes.
     */
    @Suppress("ReturnCount") // Guard clauses: not in sync, or devices to confirm first.
    suspend fun rotate(
        recoveryWords: String,
        proof: ReauthProof?,
    ): SyncResult {
        val first = sync()
        if (first !is SyncResult.Synced) return first
        mutex.withLock {
            store.ensureWritable()
            val account = refreshDevices(requireAccount())
            val active = account.pinned.filter { !it.revoked }
            val unconfirmed = active.filter { it.kem == null || !it.trusted }
            if (unconfirmed.isNotEmpty()) return SyncResult.DevicesToConfirm(unconfirmed.map { it.label })
            val api = api(account)
            val keysNow = api.accountKeys(signer(account))
            openWithWords(recoveryWords, keysNow.recoveryWrap, keysNow.keyEpoch).wipe()
            val newEpoch = account.keyEpoch + 1
            val newVk = Sodium.random(VK_BYTES)
            val newCipher = VaultCipher(newVk, account.accountId, newEpoch)
            val oldCipher = store.cipher()
            val version = account.acceptedVersion + 1
            val live = store.rows().filter { it.serverLive }
            val upserts = live.associate { it.id to newCipher.seal(oldCipher.committed(it)!!, version) }
            val manifest = Statements.manifest(upserts.map { (id, blob) -> Statements.ManifestEntry(id.toString(), version, blob) })
            val keys = store.deviceKeys()
            val sealed = active.map { sealTo(it, newVk, newEpoch, account.accountId, keys) }
            val recoveryWrap = recoveryKeyOf(recoveryWords).let { rk -> VaultKeyWraps.forRecovery(newVk, newEpoch, rk).also { rk.wipe() } }
            val head = HeadInput(version, keys.signB64u(Statements.head(account.accountId, version, newEpoch, account.deviceId, manifest)))
            val roster = keys.signB64u(Statements.roster(account.accountId, newEpoch, active.map { it.deviceId }))
            val reauth = proof?.let { proved { ReauthProver(api, signer(account)).prove(it) } }
            proved {
                api.rotate(
                    signer(account),
                    RotateRequest(
                        account.acceptedVersion,
                        newEpoch,
                        head,
                        upserts.map { (id, b) -> Upsert(id.toString(), B64u.encode(b)) },
                        emptyList(),
                        KeyBundleDto(recoveryWrap = recoveryWrap),
                        sealed,
                        roster,
                        reauth,
                    ),
                )
            }
            val next =
                account.copy(
                    acceptedVersion = version,
                    acceptedManifest = sha256B64u(manifest),
                    keyEpoch = newEpoch,
                    rotationRequired = false,
                )
            store.installVaultKey(newVk, newEpoch, account.accountId, next)
            store.apply(
                live.map { it.copy(serverVersion = version, serverBlob = upserts.getValue(it.id), dirty = false, localBlob = null) },
                emptyList(),
                next,
            )
            newVk.wipe()
        }
        return SyncResult.Synced(requireAccount().acceptedVersion, 0, 0)
    }

    /** The new key for [device], under the receiving key confirmed on this device. */
    private fun sealTo(
        device: PinnedDevice,
        vaultKey: ByteArray,
        epoch: Long,
        accountId: String,
        signer: DeviceKeys,
    ): DeviceKeyInput {
        val box = SealedVaultKey.seal(vaultKey, epoch, accountId, B64u.decode(requireNotNull(device.kem)))
        return DeviceKeyInput(
            device.deviceId,
            B64u.encode(box),
            signer.signB64u(Statements.seal(accountId, epoch, device.deviceId, box)),
        )
    }

    /**
     * Checks [recoveryWords] against the account's wrap without changing anything, so a step that
     * needs them (rotation after "sign out everywhere else") fails before it starts.
     * @throws CryptoException.AuthenticationFailed when they are wrong.
     */
    suspend fun checkRecoveryWords(recoveryWords: String) {
        val account = requireAccount()
        val keys = api(account).accountKeys(signer(account))
        openWithWords(recoveryWords, keys.recoveryWrap, keys.keyEpoch).wipe()
    }

    /** A new vault key that another device sealed to this one, not installed yet. */
    private class RotatedKey(
        val vaultKey: ByteArray,
        val account: AccountState,
        val keysRevision: Long,
    )

    /**
     * Another device rotated: the epoch only moves forward, our sealed key must be signed by a
     * trusted device, and so must the list of devices that got it: the ones left out were revoked,
     * whatever the server says about them (crypto-format.md §5.5).
     */
    private suspend fun rotatedKey(
        head: VaultHead,
        account: AccountState,
        api: UotpApi,
    ): RotatedKey {
        if (head.keyEpoch < account.keyEpoch) reject("the key epoch went back")
        val keys = api.accountKeys(signer(account))
        val sealed = keys.deviceKey ?: reject("no sealed key for the new epoch")
        if (sealed.keyEpoch != head.keyEpoch) reject("sealed key of another epoch")
        // Always read again: a device revoked since the last time cannot hand out keys.
        val current = refreshDevices(account, api)
        val sealer = current.pinnedKey(sealed.sealedBy) ?: reject("new key sealed by an untrusted device")
        val box = B64u.decode(sealed.sealedVaultKey)
        if (!Ed25519.verifyB64u(sealer, Statements.seal(account.accountId, sealed.keyEpoch, account.deviceId, box), sealed.sealSignature)) {
            reject("bad seal signature")
        }
        val roster = keys.roster?.takeIf { it.keyEpoch == sealed.keyEpoch && it.signedBy == sealed.sealedBy } ?: reject("no device list")
        val statement = Statements.roster(account.accountId, roster.keyEpoch, roster.deviceIds)
        if (account.deviceId !in roster.deviceIds || !Ed25519.verifyB64u(sealer, statement, roster.signature)) {
            reject("bad device list")
        }
        val pinned =
            current.pinned.map {
                if (it.deviceId in roster.deviceIds) it else it.copy(trusted = false, kem = null, dropped = true)
            }
        val vk = SealedVaultKey.open(store.deviceKeys(), box, sealed.keyEpoch, account.accountId)
        return RotatedKey(vk, current.copy(pinned = pinned), keys.keysRevision)
    }

    // ---- helpers ------------------------------------------------------------------------------

    private fun reject(reason: String): Nothing = throw HeadRejectedException(reason)

    private suspend fun requireAccount(): AccountState = store.account() ?: error("no account")

    private fun api(account: AccountState): UotpApi = apiFor(account.serverUrl).also { it.clockOffset = account.clockOffset }

    private companion object {
        const val FIRST_EPOCH = 1L
        const val NOT_FOUND = 404
        val WRONG_PROOF = setOf("srp_failed", "invalid_email_code", "reauth_required")
        const val MAX_COMMIT_ATTEMPTS = 3
        const val POLL_MS = 2_000L
        const val VK_BYTES = 32
        const val KEY_BYTES = 32
        const val SRP_PRIVATE_BYTES = 64
    }
}
