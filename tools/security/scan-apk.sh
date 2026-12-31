#!/usr/bin/env bash
#
# Static analysis of the built APK with MobSF: manifest, permissions, code, certificates, embedded secrets.
#
#   tools/security/scan-apk.sh <file.apk> [output dir]     default: build/security (git-ignored)
#
# Both tools run in containers without network, removed afterwards. The CI has no Docker inside its jobs: there
# MobSF is already running (MOBSF_URL, MOBSF_KEY) and gitleaks is installed. MobSF: findings of severity "high" and dangerous
# permissions fail the scan unless tools/security/mobsf-accepted.json gives a reason. gitleaks: any
# credential of a known format in the APK's code, resources or assets fails it.
# Exit code: 0 clean, 1 findings, 2 not run.
set -uo pipefail

# Renovate keeps both images up to date, digest included.
MOBSF=opensecurity/mobile-security-framework-mobsf:v4.7.1@sha256:1b45341273da0e3e520a979903b5c75a5814d165e31e3093fe20540ae70dec96
GITLEAKS=ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f

[ -s "${1:-}" ] || { echo "usage: $0 <file.apk> [output dir]" >&2; exit 2; }
apk=$(realpath "$1")
cd "$(git rev-parse --show-toplevel)" || exit 2
out=$(realpath -m "${2:-build/security}")
mkdir -p "$out"

work=$(mktemp -d "$out/apk.XXXXXX")
if [ -n "${MOBSF_URL:-}" ]; then
  key=${MOBSF_KEY:?}
  sent=$apk
  trap 'rm -rf "$work"' EXIT
  call() { curl -sS --max-time 900 "$@"; }
  mobsf_logs() { :; }
else
  MOBSF_URL=http://127.0.0.1:8000
  name="mobsf-$$"
  key=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
  sent=/tmp/app.apk
  trap 'docker rm -f "$name" >/dev/null 2>&1; rm -rf "$work"' EXIT
  docker run -d --name "$name" --network none -e MOBSF_API_KEY="$key" -e MOBSF_DISABLE_AUTHENTICATION=1 \
    -v "$apk:$sent:ro" "$MOBSF" >/dev/null || exit 2
  call() { docker exec "$name" curl -sS --max-time 900 "$@"; }
  mobsf_logs() { docker logs --tail 40 "$name" >&2; }
fi
trap 'exit 130' INT TERM
for _ in $(seq 1 90); do
  call -o /dev/null "$MOBSF_URL/" 2>/dev/null && break
  sleep 1
done

api() { local path=$1; shift; call --fail-with-body -H "Authorization: $key" "$@" "$MOBSF_URL/api/v1/$path"; }
analyse() {
  local hash
  hash=$(api upload -F "file=@$sent;type=application/vnd.android.package-archive" | python3 -c 'import json, sys; print(json.load(sys.stdin)["hash"])') || return
  api scan --data "hash=$hash" >/dev/null || return
  api report_json --data "hash=$hash" >"$out/mobsf-report.json" || return
  api scorecard --data "hash=$hash" >"$out/mobsf-scorecard.json"
}
analyse || { echo "MobSF did not complete" >&2; mobsf_logs; exit 2; }

verdict=0
python3 tools/security/mobsf_gate.py "$out/mobsf-report.json" "$out/mobsf-scorecard.json" tools/security/mobsf-accepted.json || verdict=$?

# The strings of every file in the APK (gitleaks skips binaries by itself).
python3 - "$apk" "$work" <<'PY' || exit 2
import pathlib, re, sys, zipfile
work = pathlib.Path(sys.argv[2])
with zipfile.ZipFile(sys.argv[1]) as apk:
    for n, entry in enumerate(apk.infolist()):
        data = apk.read(entry)
        text = re.findall(rb"[\x20-\x7e]{8,}", data) + [m[::2] for m in re.findall(rb"(?:[\x20-\x7e]\x00){8,}", data)]
        if text:
            safe = re.sub(r"[^A-Za-z0-9.]+", "_", entry.filename)
            (work / f"{n:04}-{safe}.txt").write_bytes(b"\n".join(text))
PY
chmod -R a+rX "$work"
if command -v gitleaks >/dev/null; then
  gitleaks dir --redact --verbose --no-banner --config tools/security/gitleaks-apk.toml "$work"
else
  docker run --rm --network none -v "$work:/apk:ro" -v "$PWD/tools/security/gitleaks-apk.toml:/rules.toml:ro" "$GITLEAKS" \
    dir --redact --verbose --no-banner --config /rules.toml /apk
fi
case $? in
  0) ;;
  1) verdict=1 ;;
  *) echo "gitleaks did not complete" >&2; exit 2 ;;
esac
exit "$verdict"
