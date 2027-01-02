# UI design system

The Android app's look: a dark-first, green-accented Material 3 Expressive theme, vector brand icons next to
every account, and screens that adapt from the Pixel 9 Pro Fold's cover display to its inner display.
The code is in `android/app/src/main/kotlin/com/alforjadigital/ultimateotp/ui/`.

![Codes](screenshots/phone-dark-codes.png)

## Identity

| | |
|---|---|
| Name | UltimateOTP |
| Mark | A padlock that shows a code and the time it has left, on lime. Original artwork. |
| Sources | `docs/branding/logo.svg` (icon with background, 108 x 108), `docs/branding/logo-mark.svg` (mark alone). Store graphics should be generated from these. |
| Launcher icon | Adaptive: `ic_launcher_background`, `ic_launcher_foreground`, `ic_launcher_monochrome` (themed icons). Its name is `launcher_name` (OTP); everywhere else the app is UltimateOTP. |
| Splash | AndroidX SplashScreen, `Theme.UltimateOTP.Starting`; it stays until the saved theme is read, so there is no light flash in dark mode. |
| In-app logo | `ic_logo.xml` through `UotpLogo`, on onboarding, the lock screen and Settings > About. |

## Palette

Defined in `ui/theme/Color.kt`; one green identity (emerald to mint), neutrals tinted slightly green.

| Role | Dark | Light |
|---|---|---|
| Background | `#0D1210` (`#000000` with "True black") | `#F4F8F5` |
| Card (surfaceContainer) | `#131A16` | `#E8EEEA` |
| Primary | `#5BE08F` on `#00391B` | `#0B7A3E` on white |
| Primary container | `#0F4F2B` | `#C6F2D5` |
| Secondary | `#A9CDB6` | `#3F6350` |
| Warning (ring "soon", callouts) | `#FFC46B` | `#9A5A00` |
| Danger (ring "now", errors) | `#FF8F87` | `#B3261E` |
| Success (synced, copied) | `#7CE9A6` | `#0B7A43` |

Dynamic colour (Android 12+) is a setting, off by default. Colour is never the only signal: the ring
always has the seconds written in it, callouts have icons, the strength meter has words and segments.

## Typography

`ui/theme/Type.kt`. The default face (Roboto) for text, with a clear scale from `headlineLarge` 30 sp
down to `labelSmall` 11 sp. Codes and recovery words use **JetBrains Mono** (OFL 1.1, bundled as
`res/font/jetbrains_mono.ttf`, a variable font) with `tnum`, so every digit has the same width:

| Style | Size | Where |
|---|---|---|
| `CodeStyles.Hero` | 52 sp, shrinks to fit | the account shown large |
| `CodeStyles.Large` | 30 sp | list cards |
| `CodeStyles.Medium` | 24 sp | grid cards |
| `CodeStyles.Small` | 17 sp | next-code preview, recovery words |

Codes are grouped as `123 456` (`1234 5678` for 8 digits; Steam's 5 characters stay whole).

## Spacing, shapes

`ui/theme/Dimens.kt`: a 4 dp grid (`Space.Xs` 4, `Sm` 8, `Md` 12, `Lg` 16, `Xl` 24, `Xxl` 32, `Huge` 48),
16 dp side gutter, 48 dp minimum touch target, corner radii 6/10/16/22/30 dp. Forms and settings are
at most 640 dp wide and centred.

## Components (`ui/components/`)

| Component | Use |
|---|---|
| `IssuerAvatar` | brand icon on its colour, or a letter on a stable colour, on an Expressive shape that is stable too |
| `SegmentedColumn`, `segmentShape` | rows that read as one block: round outside, thin gaps inside |
| `heroShape`, `badgeShape` | the shapes behind the logo and behind icon badges |
| `CountdownRing` | wavy ring, accent / amber (last third) / red (last five seconds), seconds inside |
| `Callout` | bordered info / warning / error / success card with icon |
| `StrengthMeter` | four-segment bar plus words |
| `RecoveryWordsGrid`, `CopyWordsButton` | the 24 words in a bordered 2 (3 when wide) column grid |
| `FlowScaffold`, `StepProgress`, `StepHeader` | sign-up, log-in and detail screens: top bar, wavy "Step n of m" bar, centred column |
| `SettingsGroup`, `SettingsRow`, `SettingsSwitchRow` | blocks of settings rows with round icon badges |
| `PasswordField` | password with a show/hide eye |
| `UotpLogo` | the mark on its tile |

## Screens

* **Codes** (`ui/codes/`): collapsing large top bar with search, sync state, lock and an overflow menu;
  pill tag filters and a list/grid toggle; pinned section; one block of rows per section (separate cards
  in the grid) with logo, name, grouped code and ring; tap copies (haptic; the row turns green, says when
  the clipboard is cleared), long press opens the account menu sheet (show large, edit, pin, tags, delete);
  HOTP has a next button; the last five seconds show the next code faded; the "+" button opens into
  scan, enter manually and import. The empty state offers the same three, scanning first.
* **Account shown large**: big code and ring, copy, edit, delete and pin. A screen of its own on a phone,
  the second pane when unfolded.
* **Adaptive**: compact is one column (or a 2-column grid); medium has several columns; expanded
  (>= 840 dp, e.g. the inner display) is a list plus a detail pane for the selected account.
  `WidthClass` is computed from the configuration, so fold/unfold re-lays out without losing state
  (selection, search, dialogs use `rememberSaveable`).
* **Edit**: name, tags, notes, pin and icon (an image of the phone, one of the included logos, or automatic).
* **Settings**: the sync state and a sync button on top, then blocks of rows; the theme is chosen in place.
* **Add / Sessions / Sync / Sign-up / Log-in / Lock / Welcome**: see
  `docs/screenshots/`.

## Motion, haptics, accessibility

* Expressive motion scheme. Waves stand still (a list has many rings); the ring's arc moves with each
  tick; its colour cross-fades; avatar cross-fades to a check on copy;
  screens slide and fade; predictive back is enabled (`enableOnBackInvokedCallback`).
* Haptics: `LongPress` when the menu opens, `Confirm` on copy.
* Cards are one TalkBack element with a spoken description (digits spaced, seconds left) and named
  click and long-click actions. Targets are at least 48 dp. Text is in sp and the layouts were
  rendered at font scale 1.3 and 2.0.

## Languages

English is the default (`res/values/strings.xml`); Spanish is `res/values-es/strings.xml`. Every
user-visible string is a resource: counts are `<plurals>`, several arguments use `%1$s` style
placeholders, and lint fails the build on `MissingTranslation`. `StringsParityTest` checks that each
`values-xx` has every key with the same placeholders. To add a language: copy `values/strings.xml` to
`values-xx/`, translate it, and add the tag to `AppLanguage.SUPPORTED` (the language row in Settings)
and a `language_xx` string. `res/resources.properties` makes the Android Gradle plugin generate the
`locales_config.xml` (system per-app language, Android 13+) from the `values-xx` folders. Before
Android 13 the Settings row stores the choice and applies it in `attachBaseContext`.

## Icon pack policy

See [icons.md](icons.md): Simple Icons (CC0) and 2fa.directory (MIT), vector only, and only with licences that allow
selling the app; unknown names get a stable coloured letter.

## Compact cards

Settings, Appearance. In the list each account is one line (name on the left; code, next code and ring on the right);
in the grid the tiles are smaller. From a font scale of 1.5 the line does not fit and the small tile is used.

## Deletions

Every deletion (an entry, from the trash, duplicates, the account) asks for the fingerprint or the screen lock again,
however recent the last time is: `AuthGate.delete`.

## Screenshots

`ScreenshotTest` renders the screens on the JVM (Roborazzi, Robolectric native graphics) into
`android/app/build/screenshots/<look>/` for phone, fold cover, fold inner display, light/dark, true
black and large fonts. `docs/screenshots/` holds a curated, downscaled selection. They are a review
aid, not golden files: fonts and anti-aliasing differ per host.
