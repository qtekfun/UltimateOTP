#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Known vulnerabilities in the server image, with two scanners: Trivy reads the Debian packages and the
# libraries; Grype also recognizes programs built from source, such as the Python of the official image.
#
#   tools/security/scan-image.sh <image>     the finished image, before it is published (needs Docker to build it)
#   tools/security/scan-image.sh             only what server/Dockerfile starts from, read from its registry
#
# Fails on what already has a fix: high or critical for Trivy, critical for Grype.
# The second form runs only Grype: Trivy would report the pip that our image does not keep.
# Needs both programs: tools/ci/install-tools.sh grype trivy
set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 2
rc=0
if [ $# -gt 0 ]; then
  image=$1
  trivy image --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "$image" || rc=1
else
  image=$(sed -nE 's/^FROM ([^ ]+)$/\1/p' server/Dockerfile | tail -1)
  [ -n "$image" ] || { echo "server/Dockerfile has no final image" >&2; exit 2; }
fi
echo "Grype: $image"
grype "$image" --quiet --only-fixed --fail-on critical || rc=1
exit $rc
