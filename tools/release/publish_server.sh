#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Sends the source of the server to its public repository, with the tag of the version. GitHub builds, scans
# and signs the image there (.github/workflows/image.yml of that repository).
#
#   SERVER_REPO_DEPLOY_KEY='<private key>' tools/release/publish_server.sh <version> <true|false>
#
# With false it shows what would change and sends nothing. Only the files below leave this repository.
set -euo pipefail

REPO=alforjadigital/ultimateotp-server
FILES=(
  .dockerignore
  contracts/db/migrations
  contracts/openapi.yaml
  server/Dockerfile
  server/pyproject.toml
  server/src
  server/uv.lock
  tools/ci/install-tools.sh
  tools/security/scan-image.sh
  tools/security/scan-server.sh
  tools/security/zap.conf
)

version=$1 publish=$2
cd "$(git rev-parse --show-toplevel)"
if [[ -z "${SERVER_REPO_DEPLOY_KEY:-}" ]]; then
  [[ "$publish" != true ]] || { echo "::error::Missing SERVER_REPO_DEPLOY_KEY (RELEASING.md)"; exit 1; }
  echo "::warning::Dry run without SERVER_REPO_DEPLOY_KEY: the server repository was not looked at"; exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(umask 077; printf '%s\n' "$SERVER_REPO_DEPLOY_KEY" > "$work/key")
# https://docs.github.com/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
echo "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl" > "$work/known_hosts"
export GIT_SSH_COMMAND="ssh -i $work/key -o IdentitiesOnly=yes -o UserKnownHostsFile=$work/known_hosts"
git clone -q "ssh://git@github.com/$REPO" "$work/repo"

# What the version no longer has goes away there too.
(cd "$work/repo" && git rm -rq --ignore-unmatch -- "${FILES[@]}")
git archive HEAD -- "${FILES[@]}" | tar -x -C "$work/repo"
cd "$work/repo"
git add -A
git --no-pager diff --cached --stat
[[ "$publish" == true ]] || { echo "Dry run: nothing sent"; exit 0; }
if git ls-remote --exit-code --tags origin "v$version" > /dev/null; then
  echo "v$version is already there"; exit 0
fi

git config user.name "UltimateOTP release"
git config user.email "noreply@github.com"
git diff --cached --quiet || git commit -qm "Server $version"
git tag -a "v$version" -m "UltimateOTP server $version"
git push -q --atomic origin HEAD:main "v$version"
