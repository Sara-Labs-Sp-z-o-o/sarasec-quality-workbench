#!/usr/bin/env bash
# Run SaraSec against the synthetic artifact demo and capture the actual outputs.
set -euo pipefail

output=${1:?Usage: bash examples/demo_portfolio_cli.sh OUTPUT_DIR}
mkdir -p "$output"
output=$(cd -- "$output" && pwd)
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd -- "$root"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export SARASEC_HOME="$work/state"
sarasec=(uv run --locked sarasec)
fixture=examples/targets/artifact-demo
"${sarasec[@]}" plugins bundle add

echo 'Running the synthetic JUnit and LCOV reports through SaraSec in local mode'
"${sarasec[@]}" run --manifest "$fixture/sarasec.yaml" --repo "$fixture" \
  --profile standard --context local | tee "$output/cli.txt"
printf '\n' | tee -a "$output/cli.txt"
"${sarasec[@]}" findings list --target artifact-demo | tee -a "$output/cli.txt"

# The same gate policy is used on both revisions. Only the JUnit evidence changes.
checkout="$work/checkout"
git init -q "$checkout"
git -C "$checkout" config core.hooksPath /dev/null
git -C "$checkout" config user.name "SaraSec demo"
git -C "$checkout" config user.email "demo@example.invalid"
git -C "$checkout" config commit.gpgSign false
sed 's/mode: audit/mode: gate/' "$fixture/sarasec.yaml" > "$checkout/sarasec.yaml"
cat >> "$checkout/sarasec.yaml" <<'YAML'
integrations:
  github_feedback: {mode: "on"}
YAML
cat > "$checkout/junit.xml" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="synthetic-demo" tests="2" failures="0" errors="0" skipped="0">
  <testcase classname="test_sample" name="test_zero_score"/>
  <testcase classname="test_sample" name="test_default_score"/>
</testsuite>
XML
git -C "$checkout" add -- sarasec.yaml junit.xml
git -C "$checkout" commit -qm "Add a passing synthetic test report"
base=$(git -C "$checkout" rev-parse HEAD)
cp "$checkout/sarasec.yaml" "$work/base-policy.yaml"

echo 'Creating a baseline from the passing fixture'
GITHUB_STEP_SUMMARY="$work/base-summary.md" "${sarasec[@]}" run \
  --manifest "$work/base-policy.yaml" --repo "$checkout" --profile fast \
  --context pull_request --head "$base" --json > "$work/base-report.json"

cp "$fixture/junit.xml" "$checkout/junit.xml"
git -C "$checkout" add -- junit.xml
git -C "$checkout" commit -qm "Record a new synthetic test failure"
head=$(git -C "$checkout" rev-parse HEAD)
git -C "$checkout" diff --no-color -U0 -M "$base" "$head" > "$work/changes.diff"

echo 'Running the pull-request gate against the baseline'
summary=${GITHUB_STEP_SUMMARY:-"$work/ci-summary.md"}
status=0
GITHUB_STEP_SUMMARY="$summary" "${sarasec[@]}" run \
  --manifest "$work/base-policy.yaml" --repo "$checkout" --profile fast \
  --context pull_request --baseline "$work/base-report.json" \
  --base "$base" --head "$head" --diff "$work/changes.diff" | tee "$output/ci.txt" || status=$?
printf '\nExit code: %s\n' "$status" | tee -a "$output/ci.txt"
if [[ "$status" != 1 ]] || ! grep -Fq 'Verdict: policy_failed' "$summary"; then
  echo "Expected SaraSec to block the new failure with exit code 1 and write a job summary" >&2
  exit 1
fi
cp "$summary" "$output/ci-summary.md"

gate_run_id=$(awk 'NR == 1 && $1 == "run" {print $2}' "$output/ci.txt")
if [[ -z "$gate_run_id" ]]; then
  echo "Could not locate the recorded SaraSec run" >&2
  exit 1
fi
"${sarasec[@]}" export --run-id "$gate_run_id" --format json --out "$work/head-report.json"
"${sarasec[@]}" export --run-id "$gate_run_id" --format sarif --out "$work/sarasec.sarif"
cp "$work/head-report.json" "$work/sarasec.sarif" "$output/"
