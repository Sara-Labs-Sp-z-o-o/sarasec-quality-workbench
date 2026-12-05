#!/usr/bin/env bash
# Linux x86-64 only. Keep versions/checksums and semgrep.txt reviewed together.
set -euo pipefail
export SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0

if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
  echo 'Security CI scanner installation requires Linux x86-64.' >&2
  exit 1
fi

scanner_config="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
scanner_root="${1:?usage: bash .github/scanners/install.sh INSTALL_DIRECTORY}"
mkdir -p "$scanner_root/bin" "$scanner_root/downloads"
scanner_root="$(cd -- "$scanner_root" && pwd)"

curl --fail --location --retry 3 --proto '=https' --proto-redir '=https' \
  -o "$scanner_root/downloads/trivy.tar.gz" \
  https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz
echo "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf  $scanner_root/downloads/trivy.tar.gz" | sha256sum --check
tar -xzf "$scanner_root/downloads/trivy.tar.gz" -C "$scanner_root/bin" trivy

curl --fail --location --retry 3 --proto '=https' --proto-redir '=https' \
  -o "$scanner_root/downloads/trufflehog.tar.gz" \
  https://github.com/trufflesecurity/trufflehog/releases/download/v3.99.8/trufflehog_3.99.8_linux_amd64.tar.gz
echo "7c3b02f160f28929a467e29e20fba98746e0729f6e37c3c25761e4f8789abe08  $scanner_root/downloads/trufflehog.tar.gz" | sha256sum --check
tar -xzf "$scanner_root/downloads/trufflehog.tar.gz" -C "$scanner_root/bin" trufflehog

# An isolated environment keeps Semgrep's dependencies out of the workbench lock.
# Require wheels and hashes for the complete, pinned dependency graph.
uv venv --python 3.12 "$scanner_root/semgrep"
uv pip sync --python "$scanner_root/semgrep/bin/python" --require-hashes \
  --only-binary :all: --index-url https://pypi.org/simple "$scanner_config/semgrep.txt"
ln -sfn "$scanner_root/semgrep/bin/semgrep" "$scanner_root/bin/semgrep"

check_version() {
  local expected="$1"
  shift
  local actual
  actual="$("$@" 2>&1)"
  # Trivy may print cache metadata after its version line.
  actual="${actual%%$'\n'*}"
  if [[ "$actual" != "$expected" ]]; then
    echo "Unexpected scanner version: expected '$expected', received '$actual'." >&2
    return 1
  fi
  echo "$actual"
}
check_version 'Version: 0.76.2' "$scanner_root/bin/trivy" --version
check_version 'trufflehog 3.99.8' "$scanner_root/bin/trufflehog" --version
check_version '1.185.0' "$scanner_root/bin/semgrep" --version
echo "Verified Trivy 0.76.2, TruffleHog 3.99.8 and Semgrep 1.185.0 in $scanner_root/bin"
