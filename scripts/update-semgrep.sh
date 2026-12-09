#!/usr/bin/env bash
# Refreshes the pinned Semgrep inputs of the static-analysis CI job:
#   .semgrep/requirements.txt  the Semgrep release with the hashes of all its dependencies
#   .semgrep/rules.sha256      the sha256 of each registry rule pack the job downloads
# The rule files are not stored in the repository: their licence does not allow distribution.
# Usage: scripts/update-semgrep.sh <semgrep version> <date, YYYY-MM-DD>
# The date limits dependency resolution to releases up to the end of that day, so that the
# same arguments give the same requirements. Review the diff and run the scan before you commit.
set -euo pipefail

version="${1:?usage: scripts/update-semgrep.sh <semgrep version> <date, YYYY-MM-DD>}"
date="${2:?usage: scripts/update-semgrep.sh <semgrep version> <date, YYYY-MM-DD>}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT

echo "semgrep==${version}" > "${work}/requirements.in"
# The CI job runs on ubuntu-24.04 with Python 3.12.
(cd "${work}" && uv pip compile requirements.in --generate-hashes --python-version 3.12 \
  --python-platform x86_64-unknown-linux-gnu \
  --exclude-newer "${date}T23:59:59Z" \
  --custom-compile-command "scripts/update-semgrep.sh ${version} ${date}" \
  --output-file "${root}/.semgrep/requirements.txt")

# sha256sum is missing on some systems (macOS has shasum). Both print the hash first.
sha256() {
  if command -v sha256sum > /dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

mkdir -p "${work}/rules"
: > "${root}/.semgrep/rules.sha256"
for pack in typescript nodejs secrets; do
  curl --fail --silent --show-error --location \
    --output "${work}/rules/${pack}.yml" "https://semgrep.dev/c/p/${pack}"
  echo "$(sha256 "${work}/rules/${pack}.yml")  .semgrep/rules/${pack}.yml" \
    >> "${root}/.semgrep/rules.sha256"
done
