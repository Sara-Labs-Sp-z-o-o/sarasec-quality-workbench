#!/usr/bin/env bash
# Produce private React Doctor JSON for one reviewed React project on Linux.
set -euo pipefail

if (( $# != 1 )); then
  printf 'Usage: %s REVIEWED_PROJECT_DIRECTORY\n' "$0" >&2
  exit 3
fi

producer=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
project=$(realpath -e -- "$1")
node=$(readlink -f -- "$(command -v node)")
if [[ ! -x /usr/bin/bwrap || ! -d "$project" || ! -f "$project/package.json" ]]; then
  printf 'Bubblewrap and a React project directory containing package.json are required.\n' >&2
  exit 3
fi

launcher=/react-doctor/node_modules/react-doctor/dist/cli.js
if [[ ! -f "$producer/node_modules/react-doctor/dist/cli.js" ]]; then
  printf 'Install the locked producer with npm ci --ignore-scripts --no-audit --no-fund.\n' >&2
  exit 3
fi

# No host credentials, Git configuration, user directories, or target write access.
# stdout is the upstream report. Keep it private and ingest only when this command succeeds.
timeout --kill-after=5s 180s env -i HOME=/tmp PATH=/node:/usr/bin:/bin \
  CI=1 REACT_DOCTOR_NO_TELEMETRY=1 \
  /usr/bin/bwrap --unshare-all --die-with-parent --new-session \
  --ro-bind /usr /usr --ro-bind /lib /lib --ro-bind /lib64 /lib64 \
  --proc /proc --dev /dev --tmpfs /tmp \
  --ro-bind "$node" /node/node \
  --ro-bind "$producer/node_modules" /react-doctor/node_modules \
  --ro-bind "$project" /project --chdir /project \
  /node/node "$launcher" \
  --scope full --lint --warnings --no-respect-inline-disables --blocking none --yes \
  --no-telemetry --no-supply-chain --no-cache --max-duration 150 \
  --output-dir /tmp/react-doctor --json
