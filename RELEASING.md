# Releasing

## Versions

- The version lives in one place: `appVersion` in `android/gradle.properties`, as plain SemVer: `1.2.3`. There are no release candidates.
- The Android version code is derived from it, never set by hand: `(MAJOR*10000 + MINOR*100 + PATCH) * 100 + 99`. So `0.9.0` is `90099`. The 99 keeps every version above the release candidates there were until December 2026.
- Before 1.0.0 the app is `0.x`.
- The server has the same version, in `server/src/ultimateotp/__init__.py` and `server/pyproject.toml`: a test fails if they differ.
- Never move or delete a pushed tag. If a release is wrong, fix it and tag the next version.

## Signing (one time)

Releases are signed with the project's own key, and the builds are reproducible: F-Droid builds the same source, checks that its APK matches the one published here and then ships ours. That way the app can be updated from F-Droid or from here interchangeably.

1. Create the key, and keep the file and passwords somewhere safe and **backed up**: if the key is lost, users would have to uninstall to update.
   ```sh
   keytool -genkeypair -v -keystore ultimateotp-release.jks -alias ultimateotp \
     -keyalg RSA -keysize 4096 -validity 10000
   ```
2. Add these secrets to the repository (Settings → Actions → Secrets). Only the job that signs sees them, and nothing of the project runs there:
   - `UOTP_KEYSTORE_BASE64`: `base64 -w0 ultimateotp-release.jks`
   - `UOTP_KEYSTORE_PASSWORD`, `UOTP_KEY_ALIAS` (`ultimateotp`), `UOTP_KEY_PASSWORD`
3. For F-Droid, give them the certificate fingerprint (`AllowedAPKSigningKeys` in its metadata):
   ```sh
   keytool -list -v -keystore ultimateotp-release.jks -alias ultimateotp | grep SHA256
   ```

`./gradlew assembleRelease` (in `android/`) always builds an unsigned APK, which is what F-Droid does before comparing.

### The key of the server repository

`SERVER_REPO_DEPLOY_KEY` is the private half of a deploy key of [ultimateotp-server](https://github.com/alforjadigital/ultimateotp-server) with write access. It opens nothing else. If it is lost, make another one:

```sh
ssh-keygen -t ed25519 -N '' -C 'UltimateOTP release' -f server-repo
gh repo deploy-key add server-repo.pub -R alforjadigital/ultimateotp-server --allow-write --title 'UltimateOTP release'
```

## Making a release

1. Move the `[Unreleased]` notes in `CHANGELOG.md` under `## [X.Y.Z] - YYYY-MM-DD`.
2. Set `appVersion=X.Y.Z` in `android/gradle.properties`, the same version in `server/src/ultimateotp/__init__.py` and `server/pyproject.toml`, and run `uv lock` in `server/`.
3. Write a short summary for the stores in `fastlane/metadata/android/en-US/changelogs/<versionCode>.txt` and `es-ES/changelogs/<versionCode>.txt` (at most 500 characters). Check store texts against [docs/store-checklist.md](docs/store-checklist.md).
4. Commit (`chore: release X.Y.Z`), merge to `master` when the CI is green, then tag and push the tag:
   ```sh
   git tag vX.Y.Z && git push origin vX.Y.Z
   ```
5. The **Release** workflow checks that the tag matches `appVersion`, runs `./gradlew check`, builds, signs and publishes a release with the APK, the bundle for Google Play (`.aab`, signed with the upload key), the SHA-256 of both and the notes of that version. Run by hand, it is a dry run that publishes nothing.
6. The same workflow sends the version to Google Play, to internal testing and, once a person has released a first version in closed testing, there too: see [docs/google-play.md](docs/google-play.md).
7. Its last job sends the source of the server and the tag to the public repository ([tools/release/publish_server.sh](tools/release/publish_server.sh) lists the files). There, GitHub scans the server (OWASP ZAP, Trivy, Grype), builds the image for amd64 and arm64, signs where it came from, publishes it as `ghcr.io/alforjadigital/ultimateotp-server:X.Y.Z` and then points `.env.example` to it. If a scan fails, no image comes out: fix it in the next version.
8. F-Droid picks the new tag up by itself (`UpdateCheckMode: Tags`).

## F-Droid

The recipe lives in `docs/fdroid/com.alforjadigital.ultimateotp.yml` (a draft; the file F-Droid uses is
`metadata/com.alforjadigital.ultimateotp.yml` in [fdroiddata](https://gitlab.com/fdroid/fdroiddata)). Details,
the anti-feature analysis and the native libraries question are in [docs/fdroid/README.md](docs/fdroid/README.md).

- F-Droid builds the tag from source with its own Gradle and no signing key, then compares the result with
  `Binaries` (the published APK) and publishes **our signed APK** if they match. That is why the
  build must be reproducible ([docs/reproducible-builds.md](docs/reproducible-builds.md)) and why
  `AllowedAPKSigningKeys` holds the SHA-256 of the release certificate:
  ```sh
  keytool -list -v -keystore ultimateotp-release.jks -alias ultimateotp | grep 'SHA256:'
  # lower case, without the colons
  ```
- After the recipe is merged, new tags need no recipe change (`AutoUpdateMode: Version`): the
  checkupdates bot adds the build entry. The asset name must stay `UltimateOTP-<version>.apk` and the
  tag `v<version>`.
- Fastlane texts and changelogs are read from the tag, so a store text fix ships with the next tag.
- Do not publish a tag whose APK differs from what the tag builds (for example by building on a
  machine with other tools): F-Droid would then refuse or fall back to its own signature.
