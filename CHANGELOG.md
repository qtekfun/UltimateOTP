<!--
SPDX-FileCopyrightText: 2026 UltimateOTP contributors
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versions follow [Semantic Versioning](https://semver.org). Before 1.0.0 the app and the server are in
early development: anything may change, and nothing here has been externally audited.

Android `versionCode` of each release is given next to it (see RELEASING.md); the server
has the version of the release since 0.9.0-rc.2, and the API contract (`contracts/openapi.yaml`) has its own.

## [Unreleased]

### Added

- Every release also carries the app bundle for Google Play (`.aab`), signed with the upload key. It cannot be
  installed on a phone: use the APK.

## [0.10.0] - 2027-01-02

Android `versionCode` 100099. API contract 2.2.0 (additive).

### Added
- 5,213 logos instead of 171, 1,839 of them in colour, from Simple Icons (CC0) and 2fa.directory (MIT).
- Compact cards, in the list and in the grid (Settings, Appearance).
- Settings show the version of the app and that of the server. Only the devices of an account can ask the server for it.
- The licences of the logos and a link to the source code, in Settings, About.

### Changed
- **The app needs a 64-bit phone.** On a 32-bit one, creating an account could fail for lack of memory. Android does not install this version there; the previous one keeps working.
- Every deletion asks for the fingerprint or the screen lock, also right after opening the app.
- The trash says how many days each account has left, and the delete question says that it goes there for 30 days.

### Fixed
- After removing the last account of the chosen tag, the list stayed empty with no way to clear the filter.

## [0.9.1] - 2026-12-31

Android `versionCode` 90199. The app does not change.

### Security
- The server image has Python 3.13.18, which fixes CVE-2026-115557 (critical) and other vulnerabilities of 3.13.16.
- The server image is also scanned with Grype before it is published. Trivy alone did not see the Python of the image.

### Changed
- Every version also goes to internal testing in Google Play.

## [0.9.0] - 2026-12-30

Android `versionCode` 90099. It gathers everything of the release candidates of 0.9.0. The server and its API do not change.

### Added

- **Clean duplicates**, in Settings: finds the entries that give the same code. Identical ones go with one button and the
  oldest stays. If anything differs (name, notes, tags, icon...), the app shows it and asks which one to keep. What is
  removed goes to the trash.
- The server image carries a proof of origin signed by GitHub: which workflow built it and from which commit. Check it with
  `gh attestation verify oci://ghcr.io/alforjadigital/ultimateotp-server:0.9.0 --repo alforjadigital/ultimateotp-server`.

### Changed

- New package name: `com.alforjadigital.ultimateotp`. Android sees a new app: it installs next to the old one and does not take its data.
- The encryption library is now the official libsodium 1.0.23, built in the open at
  [ultimate-sodium](https://github.com/alforjadigital/ultimate-sodium) from the source that its author signed. It replaces
  third-party bindings that carried libsodium 1.0.20, whose newer files did not match their source.
- New builds of libsodium arrive in a pull request of their own, with all the tests, and a person merges them.
- Built, signed and published from the project's own server. GitHub builds the server image, in the public repository
  [ultimateotp-server](https://github.com/alforjadigital/ultimateotp-server), which now has the source of the server too.

### Fixed

- Importing an account that was both in the list and in the trash could bring the copy in the trash back.
- `ultimateotp --version` and the metrics said 0.1.0 in every release. The server now has the version of the release, and a
  test fails if they differ.

### Security

- The app could open without asking for the fingerprint if the phone had been unlocked, or the app used, in the last 30
  seconds. It could even open again right after locking. Now it always asks, and so does autofill when the app is locked.
- The server image has pydantic 2.14.4, which fixes two ways to get unexpected data past the validation. If you run a
  server, update its image.

## [0.8.2] - 2026-12-27

Android `versionCode` 13. Tag `v0.8.2`. The server and its API do not change.

### Fixed

- The unlock button could do nothing until the app was restarted. When the screen went off, the app asked for the
  fingerprint too late, Android dropped the request without an answer, and unlocking and syncing kept waiting for it. The
  app now asks only when it is in front, asks again if there was no answer, and the button always asks.

## [0.8.1] - 2026-12-27

Android `versionCode` 12. Tag `v0.8.1`. The app does not change. If you run a server, update its image; the API and the
database stay the same.

### Security

- The server image now takes Debian's security fixes when it is built (OpenSSL, glibc and zlib among them), and CI
  looks for known vulnerabilities in the whole image.
- The APK is signed in a job of its own, away from the build and its libraries. The key is the same.

## [0.8.0] - 2026-12-27

Android `versionCode` 11. Tag `v0.8.0`. The server and its API do not change.

### Changed

- **New icon**: a padlock that shows a code and the time it has left, on lime. Also on the splash screen, inside the
  app and as a themed icon.
- The name under the icon is now **OTP**. In the phone's settings the app is still UltimateOTP.

### Security

- Guava 33.7.2 in the app, and newer versions of the build tools and of the libraries they bring: no known
  vulnerability is left in either. AGP 9.5.3, Gradle 9.9.4, ktlint-gradle 15.0.1, Roborazzi 1.82.0.

## [0.7.0] - 2026-12-26

Android `versionCode` 10. Tag `v0.7.0`. Server and API contract 2.1.0 (migration 0004). Changing the vault key needs this
version on both sides. Security fixes from an internal review; **update every phone**, and the server first if you have one.

### Security

- **Pairing** starts only from a code scanned in the app: a link opened from a page or another app does nothing. The
  phone shows the server and how many entries it will upload, asks for the six words on both screens, and changes
  nothing before that. A phone with an account cannot be moved to another one.
- **A new vault key goes only to devices confirmed on the phone that makes it**, under the key confirmed there and not the one
  the server lists. Devices are confirmed by comparing six words. Changing the key also needs the password or an
  emailed code, and carries a signed list of devices, so a revocation cannot be hidden from the others.
- A phone takes a new vault key only after checking everything that comes with it, never an older one, and never two
  different contents for the same version.
- **Links that add entries** (`otpauth://`) opened from outside are shown before anything is added.
- **Autofill** asks before it fills a guessed entry, and says where the code goes. It believes the address of a page
  only from known browsers, by their signature.
- A copied code is cleared from the clipboard even if Android ends the app in between.
- Limits on the size and cost of imported files, and a stricter check of what is a local server address.
- Server: the lockout also covers logins already under way; an emailed code only works for what it was asked for;
  revoking a device cancels the invitations it made; the answer for an unknown address no longer stands out;
  every answer carries `X-Content-Type-Options: nosniff`.

### Fixed

- Creating an account or logging in could stop with "Something went wrong on this phone" after the server had
  already accepted it, when the end of its answer arrived a moment late. Any other request could fail the same way.

## [0.6.0] - 2026-12-26

Android `versionCode` 9. Tag `v0.6.0`. The server and its API do not change.

### Added

- **Your own icons**: "Change icon" in the edit screen puts an image of the phone, or any of the included
  logos, on an account. The image is reduced and kept inside the encrypted entry, so it syncs and goes in the
  encrypted export; the app downloads nothing. Older versions of the app show the letter and keep the image.

### Fixed

- Importing an encrypted export kept no chosen icon.
- The result of an export or import is shown next to the button; it could be off the screen.

## [0.5.0] - 2026-12-26

Android `versionCode` 8. Tag `v0.5.0`. The server and its API do not change.

### Changed

- The whole app moves to **Material 3 Expressive**: large titles, rows in blocks, shaped logos, a wavy
  countdown and step bar, and springier motion.
- Copying a code turns its row green and says when the clipboard is cleared.
- The "+" button opens into its three choices instead of a sheet.
- With no accounts yet, "Scan a QR code" goes straight to the camera.
- Settings start with the sync state and a button to sync now; the theme is chosen in place.
- The welcome screen is shorter, and the logo has more contrast in the light theme.

### Added

- An account can be shown large on a phone too: long press, "Show large".
- When opening the codes with the 24 words: a paste button and a count of the words written.
- Settings have a shortcut to make new recovery words.

## [0.4.0] - 2026-12-26

Android `versionCode` 7. Tag `v0.4.0`. Server API contract **2.0.0**, crypto format **2**. An account made with 0.3.0 or earlier does not work with this
version: create it again from a phone that has the entries (they stay on the phone). The server upgrade
runs migration `0003`.

### Security

- **Post-quantum**: the vault key reaches each device with X-Wing (ML-KEM-768 and X25519 together), so a
  copy of the server's data stays closed even to a future quantum computer.
- **The password no longer opens anything on the server.** It only logs in. A new device gets the codes from
  another device (QR code) or with the 24 recovery words. If you lose every device and the words, nobody can
  recover the codes; the app says so when it shows them.
- Changing the password or the recovery words needs a fresh proof checked by the server: the current password or a
  code sent by email.
- Changing the vault key checks the 24 words first; before, mistyped words were accepted.

## [0.3.0] - 2026-10-15

Android `versionCode` 6. Tag `v0.3.0`. Server API contract **1.3.0** (server image `0.3.0`; the upgrade
needs no migration).

### Added

- Sort by: name (A to Z, the default), manual (drag to reorder), newest first, oldest first. Pinned
  entries stay on top. A local preference in Settings > Appearance.
- Sign-up stops at its first step when the address already has an account (`409 email_taken`) or sign-up
  is closed (`403 signup_disabled`), before any email is sent, instead of after the password and the
  recovery words. `POST /login/email-code` takes an optional `purpose` (`login` or `signup`).

### Fixed

- On Android 17 the app could not reach a server on the home network (a LAN address, or a name that
  split DNS resolves to one): the connection timed out and sync showed "Offline". The app now declares
  `ACCESS_LOCAL_NETWORK` and asks for it after a connection failed (docs/deploy.md).
- Settings uses two columns on an unfolded phone or a tablet instead of one narrow strip.

### Changed

- Entries without a provider are ordered by their account name, not first in the list.
- Dragging to reorder is offered only in the manual sort mode; the other modes ignore the manual order
  (which stays stored and synced).

## [0.2.1] - 2026-10-15

Android `versionCode` 5. Tag `v0.2.1`. No server change (API contract 1.2.0, image `0.2.1` is the same code as `0.2.0`).

### Added

- Settings > Account > **New recovery key**: after the current password, makes 24 new words and replaces
  the recovery wrap. The old words stop working; the password and the vault do not change.
- The next code is shown on every TOTP and Steam card from the start of the period (it was shown only in
  the last 5 seconds).

### Changed

- A server problem the app has no text for now names its problem code instead of a generic message.
- Lint no longer fails the build when a newer version of a library is published.

## [0.2.0] - 2026-10-14

Android `versionCode` 4. Tag `v0.2.0`. Server API contract 1.2.0 (server image `0.2.0`). The first version meant
for F-Droid: 0.1.2 crashes on sign-up. Upgrade note: server migration `0002` erases the client addresses
stored by 1.1.0 and cannot be undone; back up `ultimateotp.db` first.

### Features

- New design: green, dark-first theme, logo and adaptive icon, issuer logos, cards with the next code and
  a countdown ring, a two-pane layout on foldables, Spanish translation and a language setting.
- Import from Aegis, 2FAS, andOTP, Raivo and Bitwarden/Proton; trash with undo and 30-day retention (and
  recovery from the server history); manual ordering; Autofill; configurable inactivity lock; local
  exportable error log; account management (delete account, change email, sign out other devices, export).
- Server: anonymised client addresses (daily salted hash), temporary blocks with growing back-off,
  vault history, Spanish and English emails, Prometheus metrics, Grafana dashboard and alert rules.

### Known issues

- KB-6: a 32-bit process may be unable to allocate the 1 GiB Argon2id needs when creating an account
  (see docs/testing.md).
- Autofill, biometric prompts and the Keystore timing were not exercised on real hardware by the
  automated tests.

### Fixed

- Creating an account from the app crashed in release builds with
  `IllegalArgumentException: Required value was null` (in the SRP group loader), and showing the 24-word
  recovery key would have crashed right after. Every other use of the SRP group (log in on a new device,
  password change) goes through the same loader and is expected to be affected too; only the use of the
  app without a server was unaffected. The RFC 5054 group and the BIP-39 word list were read
  with a resource name relative to a class's package; R8 renames and repackages classes in the minified
  release build, so the lookup returned `null`. Debug builds and every unit test were unaffected, which
  is why the test suite stayed green. The files are now read with an absolute path through one helper
  (`CryptoResources`), and a test fails the build if any main source reads a resource relative to a
  class. Branch `fix/release-resources`, commit `b64e84e`.

### Added

- Show/hide toggle on the password fields and a button to copy the 24 recovery words. Branch
  `feat/show-password`, commit `3d0a989`.

### Changed

- Release builds are reproducible across machines: the prebuilt native libraries are packaged unstripped,
  so the APK no longer depends on whether the build machine has an NDK (the stripped and unstripped
  builds differed in every `.so`). The APK is about 190 KB larger. See docs/reproducible-builds.md.
- Gradle dependency verification: `android/gradle/verification-metadata.xml` pins the SHA-256 of every
  dependency and plugin; builds fail on an unknown or changed artifact.
- Dependabot for Gradle, uv, Docker and GitHub Actions; F-Droid store texts (English, Spanish),
  `SECURITY.md`, a security review package (docs/security-review.md) and a draft F-Droid recipe
  (docs/fdroid/).

## [0.1.2] - 2026-10-13

Android `versionCode` 3. Tag `v0.1.2`.

### Added

- Sign-up from the app, like Ente Auth: a first-run choice between **Create account** (email, emailed
  code, password and a 24-word recovery key), **Log in** and **Use without a server**. The server side is
  `POST /otp/v1/signup`, closed by default (`UOTP_SIGNUP=disabled`).
- Deployment guide: opening sign-up, creating the account from the app and closing it again.

### Known issues

- Create account crashes in the release APK (fixed in the next version, see Unreleased), and the other
  SRP flows are expected to as well. Using the app without a server works.

## [0.1.1] - 2026-10-13

Android `versionCode` 2. Tag `v0.1.1`. No change in the app.

### Changed

- The release workflow also builds the server image for amd64 and arm64 and publishes it to GHCR as
  `ghcr.io/qtekfun/ultimateotp-server:<version>`, with provenance and SBOM attestations, and the
  release notes carry its digest.

## [0.1.0] - 2026-10-13

Android `versionCode` 1. Tag `v0.1.0`. First tagged version; API contract 1.1.0, crypto format 1.1.

### Added

- Android app (Kotlin, Jetpack Compose): TOTP, HOTP and Steam codes, SHA-1/256/512; QR scanning with
  CameraX and ZXing (no Google services); `otpauth://` links; edit, tags, favourites, search.
- Offline vault: items encrypted with XChaCha20-Poly1305 and kept in an encrypted Room database; the
  secrets protecting it live in the Android Keystore (StrongBox when available) behind the device
  credential or biometrics; app lock; `FLAG_SECURE`; no Android backup.
- Import from Ente Auth (plain and encrypted), Google Authenticator migration codes and `otpauth://`
  lists; encrypted export to a `.uotp` file (Argon2id and XChaCha20-Poly1305 secretstream) and a plain
  export behind a warning.
- Sync with your own server: device keys and signed requests, vault key wrapped by the password and by a
  24-word recovery key, pairing by QR with six confirmation words, device revocation with key rotation,
  signed vault heads against rollback, live updates over SSE, password and recovery re-keying.
- Login from anywhere like Ente: emailed one-time code and an SRP-6a proof of the password (RFC 5054,
  4096-bit group, SHA-256).
- Server (Python, FastAPI, SQLite): a blob store that never sees plaintext; enrollment tokens, signed
  requests with replay protection, SRP login with lockout and rate limits, emailed codes over SMTP
  STARTTLS, ntfy and email alerts, session list, admin CLI, Docker image and Traefik deployment guide.
- Crypto format and test vectors generated with PyNaCl (`docs/crypto-format.md`,
  `docs/crypto-vectors/`), checked by both the Android and the server tests.
- GPL-3.0-or-later license; release workflow that builds and signs the APK from a `v*` tag.
