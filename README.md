# UltimateOTP

Self-hosted, end-to-end encrypted OTP authenticator: Android app + Python backend.

[![CI](https://github.com/alforjadigital/UltimateOTP/actions/workflows/ci.yml/badge.svg)](https://github.com/alforjadigital/UltimateOTP/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/alforjadigital/UltimateOTP?sort=semver)](https://github.com/alforjadigital/UltimateOTP/releases/latest)

<p align="center">
  <a href="https://github.com/alforjadigital/UltimateOTP/releases/latest"><img src="https://raw.githubusercontent.com/rubenpgrady/get-it-on-github/refs/heads/main/get-it-on-github.png" alt="Get it on GitHub" height="80"></a>
  <a href="https://apps.obtainium.imranr.dev/redirect?r=obtainium://add/https://github.com/alforjadigital/UltimateOTP"><img src="https://raw.githubusercontent.com/ImranR98/Obtainium/main/assets/graphics/badge_obtainium.png" alt="Get it on Obtainium" height="80"></a>
</p>

Like Ente Auth, the app starts with a choice: **Create account** (email, emailed code, password
and a 24-word recovery key, on a server where the owner opened sign-up with
`UOTP_SIGNUP=enabled`), **Log in** (email, code, password, recovery key) or **Use without a server**. An
enrollment token from the server's CLI and QR pairing remain available as advanced options. See
[docs/deploy.md](docs/deploy.md) §3 step 6 for setting up the first device.

Entries are encrypted on the phone. The server stores objects it cannot open: neither its owner nor your
password opens them, only your devices and the 24 words. The key reaches a new device with X-Wing
(ML-KEM-768 and X25519), so that a copy taken today stays closed to a future quantum computer. The format
is in [docs/crypto-format.md](docs/crypto-format.md). It has had no external audit.

- Design: [docs/design.md](docs/design.md)
- Owner decisions: [docs/decisions.md](docs/decisions.md)
- Import from other apps: [docs/import-formats.md](docs/import-formats.md); autofill: [docs/autofill.md](docs/autofill.md); error log: [docs/diagnostics.md](docs/diagnostics.md)
- `server/`: backend (Python, FastAPI, SQLite); source, image and installation files also in the public [ultimateotp-server](https://github.com/alforjadigital/ultimateotp-server); deployment in [docs/deploy.md](docs/deploy.md), live sync in [docs/sync.md](docs/sync.md), monitoring in [docs/monitoring/](docs/monitoring/)
- `android/`: Android app (Kotlin, Jetpack Compose)
- `contracts/`: HTTP API contract (OpenAPI)
- Tests: what each layer proves, how to run it and what still needs a real phone, see [docs/testing.md](docs/testing.md)
- Releases: built and signed by the CI on a `v*` tag, see [RELEASING.md](RELEASING.md) and [CHANGELOG.md](CHANGELOG.md); builds are reproducible ([docs/reproducible-builds.md](docs/reproducible-builds.md))
- Security: [SECURITY.md](SECURITY.md) (reporting, scope) and [docs/security-review.md](docs/security-review.md) (package for an external review)
- F-Droid: draft recipe and notes in [docs/fdroid/](docs/fdroid/README.md), checklist in [docs/store-checklist.md](docs/store-checklist.md)

## The app

Dark-first, green, with the logo of each service next to its code, a fold-aware layout, light and true
black themes, and English and Spanish. Design system: [docs/design-ui.md](docs/design-ui.md); brand icons:
[docs/icons.md](docs/icons.md).

| Codes | Grid | Add | Menu |
|---|---|---|---|
| ![Codes](docs/screenshots/phone-dark-codes.png) | ![Grid](docs/screenshots/phone-dark-codes-grid.png) | ![Add](docs/screenshots/phone-dark-add-menu.png) | ![Menu](docs/screenshots/phone-dark-item-menu.png) |

| Light | Welcome | Recovery key | Settings |
|---|---|---|---|
| ![Light](docs/screenshots/phone-light-codes.png) | ![Welcome](docs/screenshots/phone-dark-welcome.png) | ![Recovery](docs/screenshots/phone-dark-signup-recovery.png) | ![Settings](docs/screenshots/phone-dark-settings.png) |

Pixel 9 Pro Fold inner display (list and detail panes):

![Inner display](docs/screenshots/fold-inner-codes.png)

The screenshots are rendered on the JVM by `ScreenshotTest`, not on a device.

## Status

Early development. Not audited: do not trust it with real 2FA secrets yet.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
