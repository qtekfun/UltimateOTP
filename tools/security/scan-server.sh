#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# OWASP ZAP against a throwaway server: every route of the contract, passive rules and basic attacks.
#
#   tools/security/scan-server.sh [output dir]     default: build/security (git-ignored)
#
# Builds the server image and runs it with an empty database, on a Docker network without a way out and
# with nothing published on the host. ZAP has no account, so this covers what a stranger can send. Who can reach
# whose data is tested in server/tests (test_account.py, test_revocation.py, test_history.py), with real
# signatures of several accounts. Rules set apart, with the reason: tools/security/zap.conf.
# Exit code: 0 clean, 1 findings, 2 not run.
set -uo pipefail

# zaproxy/zap-stable 2.17.1 (index digest). Bump the digest and the version together.
ZAP=zaproxy/zap-stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c

cd "$(git rev-parse --show-toplevel)" || exit 2
out=$(realpath -m "${1:-build/security}")
mkdir -p "$out/zap" && chmod 0777 "$out/zap"
name="uotp-zap-$$"
trap 'docker rm -f "$name-api" >/dev/null 2>&1; docker volume rm "$name" >/dev/null 2>&1; docker network rm "$name" >/dev/null 2>&1' EXIT
trap 'exit 130' INT TERM

image=${UOTP_IMAGE:-ultimateotp-server:zap}
[ -n "${UOTP_IMAGE:-}" ] || docker build -q -t "$image" -f server/Dockerfile . >/dev/null || exit 2
docker network create --internal "$name" >/dev/null && docker volume create "$name" >/dev/null || exit 2
docker run --rm -v "$name:/data" "$image" migrate >/dev/null || exit 2
# No email in here, and neither rate limit nor blocking: the scan would only see 429 (both have their own tests).
docker run -d --name "$name-api" --network "$name" --network-alias api -v "$name:/data" \
  -e UOTP_SIGNUP=enabled -e UOTP_EMAIL_VERIFICATION=disabled -e UOTP_RATELIMIT_ENABLED=false \
  -e UOTP_BLOCK_ENABLED=false \
  "$image" api >/dev/null || exit 2
ready=
for _ in $(seq 1 60); do
  docker exec "$name-api" python -c 'import urllib.request as u; u.urlopen("http://127.0.0.1:8047/healthz")' 2>/dev/null && ready=1 && break
  sleep 1
done
[ -n "$ready" ] || { echo "the server did not start" >&2; docker logs --tail 40 "$name-api" >&2; exit 2; }

sed 's#https://otp.example.invalid#http://api:8047#' contracts/openapi.yaml >"$out/zap/openapi.yaml"
cp tools/security/zap.conf "$out/zap/zap.conf"
chmod 0644 "$out/zap/openapi.yaml" "$out/zap/zap.conf"
docker run --rm --network "$name" --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$out/zap:/zap/wrk:rw" "$ZAP" \
  zap-api-scan.py -t openapi.yaml -f openapi -c zap.conf -r zap.html -J zap.json -w zap.md -s
rc=$?
docker logs "$name-api" >"$out/zap/server.log" 2>&1
if grep -q Traceback "$out/zap/server.log"; then
  echo "the server raised an unhandled exception during the scan:" >&2
  grep -A40 -m1 Traceback "$out/zap/server.log" >&2
  exit 1
fi
case $rc in
  0) exit 0 ;;
  1 | 2) echo "ZAP: findings left (FAIL or WARN), see zap.html" >&2; exit 1 ;;
  *) echo "ZAP did not complete" >&2; exit 2 ;;
esac
