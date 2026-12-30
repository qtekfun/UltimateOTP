// SPDX-FileCopyrightText: 2026 UltimateOTP contributors
// SPDX-License-Identifier: GPL-3.0-or-later

package com.alforjadigital.ultimateotp.ui.sync

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.alforjadigital.ultimateotp.BuildConfig
import com.alforjadigital.ultimateotp.auth.AuthGate
import com.alforjadigital.ultimateotp.auth.GateResult
import com.alforjadigital.ultimateotp.core.crypto.CryptoException
import com.alforjadigital.ultimateotp.core.sync.DeviceView
import com.alforjadigital.ultimateotp.core.sync.EnrollLink
import com.alforjadigital.ultimateotp.core.sync.EnrollmentPolicy
import com.alforjadigital.ultimateotp.core.sync.HeadRejectedException
import com.alforjadigital.ultimateotp.core.sync.JoinedPairing
import com.alforjadigital.ultimateotp.core.sync.PairLink
import com.alforjadigital.ultimateotp.core.sync.SyncResult
import com.alforjadigital.ultimateotp.core.sync.account.ReauthProof
import com.alforjadigital.ultimateotp.core.sync.api.ApiException
import com.alforjadigital.ultimateotp.core.sync.api.PairingDevice
import com.alforjadigital.ultimateotp.core.sync.api.PairingResult
import com.alforjadigital.ultimateotp.core.sync.api.SessionInfo
import com.alforjadigital.ultimateotp.core.vault.VaultRepository
import com.alforjadigital.ultimateotp.sync.SyncController
import com.alforjadigital.ultimateotp.sync.SyncStatus
import com.alforjadigital.ultimateotp.util.AppSettings
import com.alforjadigital.ultimateotp.util.Settings
import com.alforjadigital.ultimateotp.util.logUnexpected
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import javax.inject.Inject

/** One step of the sync screen's flows. */
sealed interface SyncStep {
    data object Idle : SyncStep

    data class Busy(
        val what: Busy.Kind,
    ) : SyncStep {
        enum class Kind { WORKING, DERIVING_KEY }
    }

    /** Shown once after the account was created. */
    data class RecoveryWords(
        val words: List<String>,
    ) : SyncStep

    /** Existing device: QR shown, waiting for the new device to join. */
    data class PairQr(
        val link: PairLink,
    ) : SyncStep

    /** Existing device: compare these words with the new device's screen. */
    data class ConfirmPairing(
        val pairingId: String,
        val device: PairingDevice,
        val words: List<String>,
    ) : SyncStep

    /** New device: before joining, which server it is and how many entries will be uploaded to it. */
    data class ConfirmJoin(
        val link: PairLink,
        val entries: Int,
    ) : SyncStep

    /** New device: these words must match the other screen. Once [approved] there, they are confirmed here. */
    data class JoinWaiting(
        val words: List<String>,
        val approved: Boolean = false,
    ) : SyncStep

    data class Failed(
        val reason: Reason,
        /** The server's problem code for [Reason.SERVER]; never a secret. */
        val code: String? = null,
    ) : SyncStep

    data class Done(
        val what: DoneKind,
    ) : SyncStep

    enum class Reason {
        NETWORK,
        WRONG_SECRET,
        LAN_ONLY,
        REJECTED_STATE,
        REFUSED,
        SERVER,
        LOGIN_UNAVAILABLE,
        INSECURE_URL,
        UNEXPECTED,
        PAIR_LINK_OUTSIDE,
        HAS_ACCOUNT,
        CONFIRM_DEVICES,
    }

    enum class DoneKind { ENROLLED, PAIRED, PAIRING_DECLINED, ROTATED, UPLOADED, PASSWORD_CHANGED }
}

@Suppress("TooManyFunctions") // one small handler per screen action; a split would scatter the sign-in flow
@HiltViewModel
class SyncViewModel
    @Inject
    constructor(
        private val controller: SyncController,
        private val vault: VaultRepository,
        private val appSettings: AppSettings,
        private val gate: AuthGate,
    ) : ViewModel() {
        val status: StateFlow<SyncStatus> = controller.status
        val settings: StateFlow<Settings> = appSettings.settings.stateIn(viewModelScope, SharingStarted.Eagerly, Settings())
        private val _step = MutableStateFlow<SyncStep>(SyncStep.Idle)
        val step: StateFlow<SyncStep> = _step.asStateFlow()
        private val _sessions = MutableStateFlow<Map<String, SessionInfo>>(emptyMap())
        val sessions: StateFlow<Map<String, SessionInfo>> = _sessions.asStateFlow()
        private val _devices = MutableStateFlow<List<DeviceView>>(emptyList())
        val devices: StateFlow<List<DeviceView>> = _devices.asStateFlow()
        private var poll: Job? = null

        private val engine get() = controller.engine

        fun reset() {
            poll?.cancel()
            _step.value = SyncStep.Idle
        }

        fun saveServer(
            serverUrl: String,
            enrollmentUrl: String,
            allowRemote: Boolean,
        ) = viewModelScope.launch {
            gate.attempt {
                appSettings.update {
                    it.copy(
                        serverUrl = serverUrl.trim(),
                        enrollmentUrl = enrollmentUrl.trim(),
                        allowRemoteEnrollment = allowRemote,
                    )
                }
            }
        }

        /**
         * A `uotp://` link: pairing or an enrollment token. Pairing hands this vault to the account of
         * whoever made the link, so it only starts from a code [scanned] in the app, never from a
         * link that a page or another app opened, and only after the user has seen where it goes.
         */
        fun handleLink(
            link: String,
            scanned: Boolean,
            onEnrollLink: (EnrollLink) -> Unit,
        ) {
            val pair = PairLink.parse(link)
            when {
                pair == null -> EnrollLink.parse(link)?.let(onEnrollLink)
                scanned -> confirmJoin(pair)
                else -> _step.value = SyncStep.Failed(SyncStep.Reason.PAIR_LINK_OUTSIDE)
            }
        }

        private fun confirmJoin(link: PairLink) {
            viewModelScope.launch {
                _step.value =
                    if (vault.account() != null) {
                        SyncStep.Failed(SyncStep.Reason.HAS_ACCOUNT)
                    } else {
                        SyncStep.ConfirmJoin(link, vault.items.first().size)
                    }
            }
        }

        /**
         * Runs [block] behind the [AuthGate] (the operations here write Keystore secrets, and the
         * engine checks the Keystore before any request that changes the server). Declining the
         * prompt returns to the step the screen was on; the gate has told the person why.
         */
        private fun run(
            kind: SyncStep.Busy.Kind = SyncStep.Busy.Kind.WORKING,
            block: suspend () -> SyncStep,
        ) {
            viewModelScope.launch {
                val before = _step.value
                _step.value = SyncStep.Busy(kind)
                _step.value =
                    attempt {
                        when (val r = gate.run(block)) {
                            is GateResult.Done -> r.value
                            else -> before.takeUnless { it is SyncStep.Busy } ?: SyncStep.Idle
                        }
                    }
                runRefresh()
            }
        }

        private suspend fun runRefresh() {
            try {
                controller.refresh()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // The step is already shown; a failed account re-read must not end the app.
            }
        }

        /** Maps every failure to a reason the UI can explain; never shows secrets or raw errors. */
        @Suppress("TooGenericExceptionCaught") // Whatever it is, the app says so and goes on; it is logged.
        private suspend fun attempt(block: suspend () -> SyncStep): SyncStep =
            try {
                block()
            } catch (e: ApiException) {
                val reason =
                    when (e.code) {
                        "enrollment_network_denied" -> SyncStep.Reason.LAN_ONLY
                        "invalid_token", "pairing_expired", "pairing_state" -> SyncStep.Reason.REFUSED
                        else -> SyncStep.Reason.SERVER
                    }
                SyncStep.Failed(reason, e.code.takeIf { reason == SyncStep.Reason.SERVER })
            } catch (_: IOException) {
                SyncStep.Failed(SyncStep.Reason.NETWORK)
            } catch (_: CryptoException) {
                SyncStep.Failed(SyncStep.Reason.WRONG_SECRET)
            } catch (_: HeadRejectedException) {
                SyncStep.Failed(SyncStep.Reason.REJECTED_STATE)
            } catch (_: IllegalArgumentException) {
                SyncStep.Failed(SyncStep.Reason.REFUSED)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // A bug or a full disk: shown as a failed step, never as a dead process.
                logUnexpected(e)
                SyncStep.Failed(SyncStep.Reason.UNEXPECTED)
            }

        /** Enrollment and recovery go to the LAN address unless the owner allowed otherwise (decision 4). */
        private fun enrollmentUrl(server: String): String? {
            val s = settings.value
            return (choose(server, s) as? EnrollmentPolicy.Choice.Use)?.url
        }

        private fun choose(
            server: String,
            s: Settings,
        ) = EnrollmentPolicy.choose(server, s.enrollmentUrl, s.allowRemoteEnrollment, allowCleartext = BuildConfig.DEBUG)

        /** Why [enrollmentUrl] gave nothing: plain http (not allowed outside debug builds) or no LAN address. */
        private fun refusal(server: String): SyncStep.Reason =
            if (choose(server, settings.value) == EnrollmentPolicy.Choice.InsecureUrl) {
                SyncStep.Reason.INSECURE_URL
            } else {
                SyncStep.Reason.LAN_ONLY
            }

        /** Points the account at the everyday server URL after enrolling through the LAN address. */
        private suspend fun useServer(server: String) {
            val account = vault.account() ?: return
            if (account.serverUrl != server) vault.apply(emptyList(), emptyList(), account.copy(serverUrl = server))
        }

        fun bootstrap(
            server: String,
            token: String,
            password: String?,
            label: String,
            emailCode: String,
        ) = run(SyncStep.Busy.Kind.DERIVING_KEY) {
            val url = enrollmentUrl(server) ?: return@run SyncStep.Failed(refusal(server))
            val words = engine.bootstrap(url, token.trim(), password, label, emailCode.trim().ifBlank { null })
            useServer(server)
            controller.syncNow()
            SyncStep.RecoveryWords(words)
        }

        fun enrollWithRecoveryKey(
            server: String,
            token: String,
            words: String,
            label: String,
        ) = run {
            val url = enrollmentUrl(server) ?: return@run SyncStep.Failed(refusal(server))
            engine.enrollWithRecoveryKey(url, token.trim(), words, label)
            useServer(server)
            controller.syncNow()
            SyncStep.Done(SyncStep.DoneKind.ENROLLED)
        }

        /** Email + emailed code + SRP password login (decisions 6 and 13): waits for the contract. */
        fun loginUnavailable() {
            _step.value = SyncStep.Failed(SyncStep.Reason.LOGIN_UNAVAILABLE)
        }

        // ---- pairing ------------------------------------------------------------------------------

        fun startPairing() =
            run {
                val link = engine.startPairing()
                poll =
                    viewModelScope.launch {
                        var candidate: Pair<PairingDevice, List<String>>? = null
                        while (isActive && candidate == null) {
                            delay(POLL_MS)
                            candidate = runCatching { engine.pairingCandidate(link.pairingId) }.getOrNull()
                        }
                        candidate?.let { (device, words) -> _step.value = SyncStep.ConfirmPairing(link.pairingId, device, words) }
                    }
                SyncStep.PairQr(link)
            }

        fun approve(step: SyncStep.ConfirmPairing) =
            run {
                engine.approvePairing(step.pairingId, step.device)
                SyncStep.Done(SyncStep.DoneKind.PAIRED)
            }

        fun decline(step: SyncStep.ConfirmPairing) =
            run {
                engine.rejectPairing(step.pairingId)
                SyncStep.Done(SyncStep.DoneKind.PAIRING_DECLINED)
            }

        private class Approved(
            val joined: JoinedPairing,
            val label: String,
            val result: PairingResult,
        )

        private var approved: Approved? = null

        /** The user accepted [SyncStep.ConfirmJoin]: joins and waits for the other device. Nothing is stored yet. */
        fun join(
            link: PairLink,
            label: String,
        ) {
            poll?.cancel()
            poll =
                viewModelScope.launch {
                    _step.value = SyncStep.Busy(SyncStep.Busy.Kind.WORKING)
                    _step.value =
                        attempt {
                            when (val r = gate.run { engine.joinPairing(link, label) }) {
                                is GateResult.Done -> waitForApproval(r.value, label)
                                else -> SyncStep.Idle
                            }
                        }
                }
        }

        private suspend fun waitForApproval(
            joined: JoinedPairing,
            label: String,
        ): SyncStep {
            _step.value = SyncStep.JoinWaiting(joined.sasWords)
            val result = engine.awaitPairing(joined) ?: return SyncStep.Done(SyncStep.DoneKind.PAIRING_DECLINED)
            approved = Approved(joined, label, result)
            return SyncStep.JoinWaiting(joined.sasWords, approved = true)
        }

        /** The words match on both screens: only now does this vault become part of the account. */
        fun finishJoin() {
            val pairing = approved ?: return
            run {
                engine.adoptPairing(pairing.joined, pairing.label, pairing.result)
                approved = null
                controller.syncNow()
                SyncStep.Done(SyncStep.DoneKind.PAIRED)
            }
        }

        /** The words differ, or the user changed their mind: the answer is thrown away. */
        fun abandonJoin() {
            poll?.cancel()
            approved = null
            _step.value = SyncStep.Done(SyncStep.DoneKind.PAIRING_DECLINED)
        }

        // ---- account ------------------------------------------------------------------------------

        fun syncNow() = controller.syncNow()

        fun loadDevices() =
            viewModelScope.launch {
                _devices.value = runCatching { engine.devices() }.getOrDefault(_devices.value)
                _sessions.value = runCatching { engine.sessions().associateBy { it.deviceId } }.getOrDefault(_sessions.value)
            }

        fun trust(device: DeviceView) =
            viewModelScope.launch {
                gate.attempt { engine.trustDevice(device) }
                loadDevices()
            }

        fun revoke(deviceId: String) =
            run {
                engine.revoke(deviceId)
                loadDevices()
                SyncStep.Idle
            }

        /** Needs the 24 words, since the new vault key is wrapped for them again, and a fresh proof. */
        fun rotate(
            recoveryWords: String,
            proof: ReauthProof,
        ) = run(SyncStep.Busy.Kind.DERIVING_KEY) {
            // Left empty: an account without a password nor an email has nothing to prove.
            val given = proof.takeUnless { it is ReauthProof.Password && it.password.isEmpty() }
            when (engine.rotate(recoveryWords, given)) {
                is SyncResult.Synced -> SyncStep.Done(SyncStep.DoneKind.ROTATED)
                is SyncResult.DevicesToConfirm -> SyncStep.Failed(SyncStep.Reason.CONFIRM_DEVICES)
                else -> SyncStep.Failed(SyncStep.Reason.REJECTED_STATE)
            }
        }

        /** Decision 12: re-seed a server restored from an old backup with this device's copy. */
        fun uploadLocalCopy() =
            run {
                when (engine.uploadLocalCopy()) {
                    is SyncResult.Synced -> SyncStep.Done(SyncStep.DoneKind.UPLOADED)
                    else -> SyncStep.Failed(SyncStep.Reason.REJECTED_STATE)
                }
            }

        /** Emails a code to the account's address, the proof when the password is forgotten. */
        fun sendProofCode() =
            viewModelScope.launch {
                // With no answer the person simply gets no email and can ask again.
                runCatching { engine.requestReauthCode() }
            }

        /** A new 24-word recovery key (the old words stop working). */
        fun newRecoveryKey(proof: ReauthProof) =
            run(SyncStep.Busy.Kind.DERIVING_KEY) {
                SyncStep.RecoveryWords(engine.newRecoveryKey(proof))
            }

        /** New master password; [proof] is the current one or the emailed code. */
        fun changePassword(
            newPassword: String,
            proof: ReauthProof,
        ) = run(SyncStep.Busy.Kind.DERIVING_KEY) {
            engine.changePassword(newPassword, proof)
            SyncStep.Done(SyncStep.DoneKind.PASSWORD_CHANGED)
        }

        private companion object {
            const val POLL_MS = 2_000L
        }
    }
