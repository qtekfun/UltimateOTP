#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Known vulnerabilities (osv.dev) in the dependencies.
#
#   tools/security/scan-deps.sh [output dir]     default: build/security (git-ignored)
#
# What ships fails the scan: the libraries inside the APK, from the list that the licence check writes
# (run `./gradlew :app:licenseeAndroidRelease` in android/ first), and the server's lock file.
# Build tools (Gradle plugins and what they bring) are only reported: they are pinned by hash, are not in
# the APK, and most can only be raised by their own plugin. Accepted findings, each with its reason
# and an end date: tools/security/osv-scanner.toml. Exit code: 0 clean, 1 findings, 2 not run.
set -uo pipefail

# The version and its digest change together, by hand.
OSV=ghcr.io/google/osv-scanner:v2.8.1@sha256:d643fe87a1690564aad3675d994a2b602b03ac8284f54ee832b2222d0c0c2612

cd "$(git rev-parse --show-toplevel)" || exit 2
out=$(realpath -m "${1:-build/security}")
mkdir -p "$out"
libraries=android/app/build/reports/licensee/androidRelease/artifacts.json
[ -s "$libraries" ] || { echo "missing $libraries: run ./gradlew :app:licenseeAndroidRelease" >&2; exit 2; }

mkdir -p "$out/apk"
python3 - "$libraries" >"$out/apk/gradle.lockfile" <<'PY' || exit 2
import json, sys
found = json.load(open(sys.argv[1]))
assert found, "no libraries listed"
print("# This is a Gradle generated file for dependency locking.")
for a in found:
    print(f"{a['groupId']}:{a['artifactId']}:{a['version']}=releaseRuntimeClasspath")
print("empty=")
PY

# In the CI the scanner is installed (tools/ci/install-tools.sh); elsewhere, its image.
if command -v osv-scanner >/dev/null; then
  src=$PWD reports=$out
  osv() { osv-scanner scan source --config tools/security/osv-scanner.toml "$@"; }
else
  src=/src reports=/out
  osv() { docker run --rm -v "$PWD:/src:ro" -v "$out:/out:ro" "$OSV" scan source --config /src/tools/security/osv-scanner.toml "$@"; }
fi

echo "== What ships: the APK's libraries and the server"
osv --lockfile "$reports/apk/gradle.lockfile" --lockfile "$src/server/uv.lock" | tee "$out/deps-shipped.txt"
shipped=${PIPESTATUS[0]}

echo "== Build tools (report only)"
osv --lockfile "$src/android/gradle/verification-metadata.xml" --format markdown >"$out/deps-build.md"
build=$?
echo "report: deps-build.md"

# 1 means vulnerabilities; anything above, that the scanner itself failed (network, unreadable file).
if [ "$shipped" -gt 1 ] || [ "$build" -gt 1 ]; then echo "the dependency scan did not complete" >&2; exit 2; fi
exit "$shipped"
