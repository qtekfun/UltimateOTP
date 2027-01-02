#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Installs the named checkers in ~/.local/bin, for a CI job: gitleaks, osv-scanner, actionlint, grype, trivy.
# Dependabot does not know them: the version and its checksum change together, by hand.
set -euo pipefail

GITLEAKS_VERSION=v8.30.1 # github.com/gitleaks/gitleaks
GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
OSV_SCANNER_VERSION=v2.8.1 # github.com/google/osv-scanner
OSV_SCANNER_SHA256=57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f
ACTIONLINT_VERSION=v1.7.12 # github.com/rhysd/actionlint
ACTIONLINT_SHA256=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
GRYPE_VERSION=v0.124.0 # github.com/anchore/grype
GRYPE_SHA256=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe
TRIVY_VERSION=v0.77.0 # github.com/aquasecurity/trivy
TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6

fetch() { # url sha256 file
  curl -fsSL --retry 5 --retry-all-errors -o "$3" "$1"
  echo "$2  $3" | sha256sum -c -
}

work=$(mktemp -d)
bin=$HOME/.local/bin
mkdir -p "$bin"
echo "$bin" >> "${GITHUB_PATH:-/dev/null}"
trap 'rm -rf "$work"' EXIT
for tool in "$@"; do
  case "$tool" in
    gitleaks)
      fetch "https://github.com/gitleaks/gitleaks/releases/download/$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION#v}_linux_x64.tar.gz" \
        "$GITLEAKS_SHA256" "$work/gitleaks.tgz"
      tar -xzf "$work/gitleaks.tgz" -C "$bin" gitleaks ;;
    osv-scanner)
      fetch "https://github.com/google/osv-scanner/releases/download/$OSV_SCANNER_VERSION/osv-scanner_linux_amd64" \
        "$OSV_SCANNER_SHA256" "$work/osv-scanner"
      install -m 755 "$work/osv-scanner" "$bin/osv-scanner" ;;
    actionlint)
      fetch "https://github.com/rhysd/actionlint/releases/download/$ACTIONLINT_VERSION/actionlint_${ACTIONLINT_VERSION#v}_linux_amd64.tar.gz" \
        "$ACTIONLINT_SHA256" "$work/actionlint.tgz"
      tar -xzf "$work/actionlint.tgz" -C "$bin" actionlint ;;
    grype)
      fetch "https://github.com/anchore/grype/releases/download/$GRYPE_VERSION/grype_${GRYPE_VERSION#v}_linux_amd64.tar.gz" \
        "$GRYPE_SHA256" "$work/grype.tgz"
      tar -xzf "$work/grype.tgz" -C "$bin" grype ;;
    trivy)
      fetch "https://github.com/aquasecurity/trivy/releases/download/$TRIVY_VERSION/trivy_${TRIVY_VERSION#v}_Linux-64bit.tar.gz" \
        "$TRIVY_SHA256" "$work/trivy.tgz"
      tar -xzf "$work/trivy.tgz" -C "$bin" trivy ;;
    *) echo "unknown tool: $tool" >&2; exit 2 ;;
  esac
done
