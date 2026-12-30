#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Installs what the build needs from the Android SDK, for a CI job, and exports ANDROID_HOME to its next steps.
set -euo pipefail

FILE=commandlinetools-linux-17093898_latest.zip
SHA256=c71a5ad028f8cd0ed744b0876beb0007f93d082a7ba3e215685bb2b6420da9d3
PACKAGES=("platforms;android-37.1" "build-tools;36.0.0")

export ANDROID_HOME=${ANDROID_HOME:-/opt/android-sdk}
zip=$(mktemp)
curl -fsSL --retry 5 --retry-all-errors -o "$zip" "https://dl.google.com/android/repository/$FILE"
echo "$SHA256  $zip" | sha256sum -c -
mkdir -p "$ANDROID_HOME/cmdline-tools"
unzip -q "$zip" -d "$ANDROID_HOME/cmdline-tools"
mv "$ANDROID_HOME/cmdline-tools/cmdline-tools" "$ANDROID_HOME/cmdline-tools/latest"
rm "$zip"
sdkmanager="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
# `yes` ends with SIGPIPE when sdkmanager has read enough.
(yes || true) | "$sdkmanager" --licenses > /dev/null
"$sdkmanager" --install "${PACKAGES[@]}" > /dev/null
echo "ANDROID_HOME=$ANDROID_HOME" >> "${GITHUB_ENV:-/dev/null}"
