# Owner decisions (2026-10-13)

These answer the open questions in `design.md` §7 and override it where they differ.

1. **Live sync is required in the MVP.** Changes on one device must reach the others without a manual export/import.
2. **Password-wrapped vault key on the server, like Ente Auth.** The server stores the vault key encrypted under a key derived from the user's password (Argon2id). It is fetched by new or reinstalled devices and decrypted only on the client. The server never sees the password, the derived key or the plaintext vault key. A recovery key wraps the vault key too.
3. **Export format: the most secure option.** Password-protected exports use Argon2id (libsodium "sensitive" limits) and XChaCha20-Poly1305 secretstream, the same primitives as the vault, and not age/scrypt. Document the parameters and the reasoning in `docs/crypto-format.md`.
4. **Device enrollment from outside the LAN: allowed, the way Ente Auth does it** (decided 2026-10-13, see 6).
5. **Scope:** an Android app (Kotlin + Jetpack Compose, F-Droid) and a Python backend at least. Other clients (CLI, desktop, web, iOS) are later milestones, but the API and crypto formats must not lock them out.

## Round 2 (2026-10-13): "as close to Ente Auth as possible"

Guiding rule from the owner: when in doubt, behave like Ente Auth. These decisions answer the backend's open questions and override `design.md` where they differ.

6. **Login from anywhere with the password, like Ente (SRP).** A new or reinstalled device can sign in from outside the LAN with username + password. The server releases the password-wrapped vault key (and key attributes) only after an SRP-6a proof of the password: RFC 5054, 4096-bit group and SHA-256, as Ente uses. The server stores only the SRP verifier, never the password or a password hash usable to log in.
   - The SRP password input is derived client-side from the same Argon2id output as the KEK. Use a separate subkey via a libsodium KDF context, so the verifier never reveals the KEK. Ente does the same, with a login subkey from the KEK.
   - After a successful SRP login, the device registers its Ed25519 key in the same flow and from then on signs every request, as designed.
   - Pairing by QR from an existing device (the current flow) stays as an alternative, and LAN-only enrollment tokens stay for the first device or account bootstrap.
   - `UOTP_ENROLLMENT_SCOPE` defaults to `anywhere` for SRP login. Pairing and bootstrap-token routes keep their own setting, default `lan`.
   - Strong per-account and per-IP rate limits on the SRP routes, a lockout with exponential backoff, and CrowdSec-friendly security events in the logs.
7. **New-login notifications, like Ente's login emails, sent via ntfy.** The server sends an ntfy message when:
   - a device logs in or is enrolled;
   - a device is revoked;
   - the recovery key is used;
   - the vault key is rotated;
   - SRP login fails repeatedly for an account.

   Configured with `UOTP_NTFY_URL` plus a token from a Docker secret. Optional: when unset, the events are only logged.
8. **Administration: CLI only, like a self-hosted Ente museum.** No admin web page.
   - Accounts are created with the CLI.
   - Public sign-up is disabled by default (`UOTP_SIGNUP=disabled`), like `internal.disable-registration` in museum.
9. **Device labels and session metadata stay in plaintext on the server**, like Ente's active-sessions list (device name, app version, last seen, last IP). The app shows an "Active sessions" screen where any device can revoke another. OTP data, labels of OTP entries, issuers and tags stay end-to-end encrypted.
10. **Recovery key: 24 words, like Ente.** The recovery key is shown once as a 24-word BIP-39 mnemonic of 256-bit entropy. It is stored by the user and wraps the vault key; the server keeps only that wrapped copy.
11. **Export compatible in spirit with Ente's encrypted export.** Argon2id plus XChaCha20-Poly1305 secretstream with the KDF params in the header, as in 3. Import of Ente's plain and encrypted exports remains in scope.
12. **Server backups and rollback:** documented as the backend says. Restoring an old server backup looks like a rollback to devices; the app offers "upload my local copy" to re-seed the server from a device after a restore.
13. **Email one-time codes, like Ente, sent through Resend** (decided 2026-10-13).
    - The account identifier is an email address.
    - Logging in on a new device requires, in this order:
      1. a 6-digit one-time code sent by email: valid 10 minutes, single use, at most 5 attempts, then rate-limited;
      2. the SRP password proof from 6.
    - The email check is on by default for every new-device login. Like Ente's "email verification" setting, the owner can turn it off per account from the CLI, but not by default.
    - Email is also used for account creation (when the CLI creates an account, the email must be verified once).
    - Recovery-key use and vault-key rotation send an email notice in addition to ntfy (7).
    - The server never puts secrets, codes of OTP entries or vault data in emails, only the login code and event notices.
    - **Transport:** SMTP with STARTTLS on port 587 to Resend, the relay the owner already uses for Ente (`smtp.resend.com`, user `resend`, the password being the Resend API key). The settings are `UOTP_SMTP_HOST`, `UOTP_SMTP_PORT`, `UOTP_SMTP_USER` and `UOTP_SMTP_FROM`. The API key comes from a Docker secret, never an env var or the logs.
    - If SMTP is not configured, the server refuses to start unless `UOTP_EMAIL_VERIFICATION=disabled` is set explicitly (for local development).
    - Codes are stored hashed (SHA-256 with a per-code salt) and compared in constant time.
    - Per-email and per-IP send limits stop the server from being used to spam mailboxes.

## Round 3 (2026-10-13): product, server and release decisions

Answers of the owner to the product questionnaire. They set the backlog and the order of work.

14. **Next features of the app:** Android Autofill (offer the OTP code in other apps' login forms), importers for Aegis, 2FAS, andOTP/Raivo and Bitwarden/Proton, a trash with 30 days of undo, and manual ordering. Not asked for now: a home-screen widget, a quick-settings tile, Wear OS.
15. **Clients: Android only for now.** Desktop, CLI, web and iOS stay out of scope. The crypto and wire formats must keep them possible.
16. **Codes are visible by default** once the app is unlocked, like Ente Auth. "Hide until tapped" is an optional setting, off by default.
17. **Identity: green accent, name "UltimateOTP".**
18. **Distribution: our own releases, F-Droid and, since December 2026, Google Play** ([google-play.md](google-play.md)). Not IzzyOnDroid.
19. **Server logging and abuse handling:**
    - Client addresses are anonymised with a salted hash whose salt rotates daily: repeated attempts from one address are visible within a day, the address cannot be recovered or linked across days.
    - Many failed attempts from one client lead to a temporary block with growing back-off (15 min, 1 h, 24 h), and a structured event that CrowdSec can parse.
20. **Server features to add:** vault history (it enables the trash), emails in the language of the app (Spanish and English), and a Grafana dashboard with alert rules for the homelab's Prometheus. Sharing entries between accounts is not wanted.
21. **Account management from the app:** delete the account, change the email, sign out of every other device, export everything.
22. **Security work:** an external review before 1.0, and a configurable inactivity lock.
23. **Diagnostics:** a local, exportable error log (no network, redacted).
24. **Order of work:** design first (0.2.0), then the server work, the app features and the tests.

### Decisions taken by the coordinator, pending the owner's confirmation

These were judgement calls made while implementing; each can be reversed.

- `last_ip` in the sessions list is an opaque per-day client id, not an address, and the 1.1.0 values are erased by migration `0002`. This follows "the address never reaches storage" and departs from decision 9's "last IP".
- Tombstones are never compacted by default (`UOTP_TOMBSTONE_RETENTION_DAYS=0`): safe for the trash, the vault grows slowly.
- Rotating the vault key clears the history and the trash (security over undo).
- A phone that loses its Keystore key stays on the lock screen: there is no destructive "start over" action yet.
- `UOTP_EMAIL_VERIFICATION` and `UOTP_SIGNUP` follow Ente's defaults: codes on, sign-up closed once the owner has an account.

### Implementation record: server hardening and account management (items 19–21)

Contract 1.2.0. Implementation notes are in `docs/deploy.md` §6 to §10.

- **Client IPs are anonymized everywhere.** A salted hash with a daily rotating salt
    (`HMAC-SHA256(daily_salt, ip)` truncated; IPv6 as its /64; salt from a server secret and the
    UTC date). Applies to the access log, security events, ntfy and email notices, rate-limit keys
    and metrics. The raw address stays in memory for the request. Consequence recorded here: the
    active-sessions `last_ip` now shows the opaque daily id, not an address.
- **Temporary blocking with a growing back-off**: 15 min, 1 h, 24 h across routes per
    anonymized client, decaying after a quiet period, a login does not erase it, the LAN is exempt,
    configurable with `UOTP_BLOCK_*`, CLI `blocks`, a `client.blocked` event for CrowdSec.
- **Vault history** (30 days by default, capped) enables the app's trash and undo; key rotation
    clears it.
- **Emails in `es` or `en`** from `Accept-Language` or a `lang` field, fallback `en`.
- **Account management routes**: delete the account (fresh email code or SRP proof), change the
    email (code to the new address), sign out every other device, export everything.
- **Prometheus metrics, a Grafana dashboard and alert rules** (`docs/monitoring/`).

## Round 4 (2026-12-26): post-quantum and strict by default

The owner took the project up again. There is no server running and no real data on one, so these change the format without a migration.

25. **The server stores objects it cannot open, also against a future quantum computer.** The vault key goes to each device with
    X-Wing (ML-KEM-768 and X25519 together) instead of X25519 alone. Items and wraps already use 256-bit symmetric keys and do not change.
26. **Strict mode always; it replaces decision 2.** The server never holds the vault key under the password, so a copy of its database
    gives nothing to guess passwords against that opens the vault. The password only logs in. A new device gets the vault key from
    another device (QR) or from the 24 recovery words, and rotating the key asks for those words. Losing every device and the words
    loses the vault, and the app must say so when it shows them.
27. **Later:** post-quantum login and signatures. Breaking today's SRP or Ed25519 does not open what is stored.
28. **The app moves to Material 3 Expressive**, with sketches for the owner first.

## Round 5 (2026-12-26): after the internal security review

29. **Pairing links work only inside the app.** The system still opens `uotp://` links, for enrollment tokens, but a pairing link from
    outside is refused with an explanation.
30. **The new vault key goes to confirmed devices only**, and a rotation stops until every device is confirmed or revoked.
31. **Rotation needs a fresh proof; signing out devices does not**, so that a lost phone can be cut off at once.
