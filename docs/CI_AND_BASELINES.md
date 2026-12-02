# CI, baselines and policy

> **Status: implemented (E-BPR05).** `sarasec run` classifies findings against a baseline report, applies the manifest's policy and exits with a documented code. `sarasec export` writes portable reports. Not implemented: producing the baseline automatically from a git ref (CI does it, see the example) and separate GitHub check runs.

## How a verdict is reached

```mermaid
flowchart LR
    S[Scan head] --> C[Classify against baseline]
    B[Baseline report of the base revision] --> C
    R[Line diff from git] --> C
    C --> P[Policy: thresholds + waivers]
    P --> V[Verdict + exit code]
    V --> E[Exports: JSON, Markdown, SARIF, agent brief, summary]
```

1. The scan produces module results and findings, as before. Its `report_digest` identifies this scan evidence only.
2. Each finding is compared with the baseline and gets a relation: `new`, `regressed`, `existing` or `unclassified`. Findings present only in the baseline are `resolved`.
3. The policy turns relations, thresholds and waivers into a status, an exit code and a verdict, stored with the run and carrying its own `verdict_digest`.

## Exit codes

| Code | Run status | Meaning |
|---|---|---|
| `0` | `passed` | Required results are complete and no gate finding blocks. Audit findings are still listed. |
| `1` | `policy_failed` | At least one finding blocks under the policy. |
| `2` | `incomplete` | A check errored, was unavailable or analyzed nothing, or a gate lacks comparable baseline evidence when required. A required CI gate must treat `2` as failure. |
| `3` | | Invalid configuration or setup, including a corrupt, edited or foreign baseline. |
| `130` | `cancelled` | The run was cancelled. |

A proven violation wins over incompleteness: when both exist the run is `policy_failed` (`1`) and the verdict still lists what was incomplete.

## Baselines

```bash
sarasec run --manifest base/sarasec.yaml --repo base --context pull_request \
  --head "$BASE_SHA" --json > base-report.json
sarasec run --manifest base/sarasec.yaml --repo head --context pull_request \
  --baseline base-report.json --base "$BASE_SHA" --head "$HEAD_SHA" \
  --diff changes.diff          # git diff --no-color -U0 -M BASE HEAD
```

`--baseline` takes an exported JSON report or the id of a stored run. A baseline is accepted only if all of this holds:

The TUI run screen can select a verified stored run for the current target and enter its recorded head revision as the base. It displays the policy verdict and baseline state with the stored results. Expand **Comparison files** in run setup to attach a Git diff and optional rename list for the selected base and head. These inputs match the CLI flags `--diff` and `--renames`. The same section accepts an exported baseline JSON file instead of a stored run. The file supplies Base when that field is empty.

| Check | Failure |
|---|---|
| The file is a run report whose content matches its own report digest | exit `3` (corrupt or edited) |
| Its integrity seal (v1) is present and matches: target, repository, revisions, context, profile, plan and manifest digests | exit `3` (identity edited, or a report from before sealing, which must be regenerated) |
| It is for the same target and repository | exit `3` |
| It records the revision it scanned, and that revision equals `--base` | the baseline is *unusable*. The run is `incomplete` when a gate requires comparison. |

The digest check detects corruption and careless edits. It does not authenticate who produced the report: keep the baseline artifact in a place the pull request cannot write, and produce it on the protected base revision.

### What can be compared

Each module is compared on its own. Its base result must have completed with analyzed units and match the head on engine, engine version, plugin package digest and version, plugin configuration digest and coverage unit. If the supplied baseline is incompatible, the module's findings stay `unclassified` and the reason is listed. An incompatible gate check makes the run `incomplete` even when the head has no findings. A clean gate check can bootstrap a baseline when none is supplied. After a planned upgrade, produce a fresh baseline.

### Matching

Findings are matched by fingerprint, which does not include line numbers, so moving code keeps its identity. A finding whose severity is higher than the baseline's is `regressed`.

The normalizer merges findings with the same engine, rule, path and message into one fingerprint and keeps each location, so a finding can have several *occurrences*. They are compared too:

| Supplied | Rule |
|---|---|
| any | more occurrences than the baseline: `regressed` ("occurrences rose from 1 to 2") |
| `--diff` from `git diff --no-color -U0 -M BASE HEAD` | every head occurrence must sit on an **unchanged** baseline line, mapped through the diff. An occurrence on an edited line, or one that replaced another, is `regressed`, even when the count is equal. |
| no diff, one occurrence | allowed to move: it is the same finding at another line |
| no diff, several occurrences | they must have shifted together by one offset; anything else is `regressed`, because a replacement cannot be ruled out |
| a diff that cannot be read (a malformed path, or one outside the repository) | the run is rejected with exit `3`; a library caller gets every occurrence as `regressed`. A partly unreadable diff is no evidence about any file |

The line diff also supplies renames, so a finding in a moved file stays attached to its debt; `--renames FILE` (`git diff --name-status -M`) still works on its own. A renamed file's findings are matched to the base findings of the old path with the same rule, symbol and message, each base finding at most once. Without any rename information a moved file's findings are `new`. Paths git quotes because of unusual characters (non-ASCII, quotes, control characters) are decoded. `--renames` still ignores quoted paths, which can only make a verdict stricter.

Because only unchanged lines count as existing, an offending line you edit but leave violating counts as a regression: fix it or accept it with a waiver. This is the usual "no new violations on changed code" reading.

## Policy

```yaml
policy:
  strategy: baseline_aware
  critical_legacy_policy: explicit_approval_required   # or "off"
  thresholds:
    default: {min_severity: low, min_confidence: medium}
    security.secrets: {min_severity: info, min_confidence: low}
```

Only `gate` mode modules can block. For each gate finding, in this order:

| Situation | Effect |
|---|---|
| An active waiver covers it | accepted, listed under waived |
| Verification status `review_required` | listed, never blocks |
| Below the module's severity or confidence threshold | ignored |
| `new` or `regressed` | **blocks** |
| `existing` and `critical`, while `critical_legacy_policy` is `explicit_approval_required` | **blocks** until a waiver records the approval |
| `existing` otherwise | allowed, reported as debt |
| `unclassified` | the run is `incomplete` |

Audit findings are visible and nonblocking. An errored, unavailable or empty audit or gate check makes the run `incomplete`. Advisory module errors remain visible in the report and do not change completeness when audit or gate checks run. Pull-request runs require a verified audit or gate result. Outside pull requests, a standalone advisory run reports its own completeness. Cancellation still ends the entire run.

Thresholds default to `low` severity and `medium` confidence. Policy reads no model output and no clock except the evaluation date, so the same report, manifest, baseline and date give the same verdict.

## Waivers

```yaml
waivers:
  - id: legacy-e501
    module: quality.ruff
    rule_id: E501
    path: src/legacy/**
    reason: Legacy module scheduled for removal in the Q3 rewrite
    approver: wiktor
    created: 2026-01-10
    expires: 2026-03-10
```

A waiver names one finding (`fingerprint`) or one rule together with a path glob. A fingerprint waiver approves the finding **as reviewed**: one occurrence unless `occurrences: N` says otherwise. If the finding later has more occurrences, or an occurrence other than the ones the baseline had (a diff shows one replaced), the waiver no longer covers it, the verdict reports the waiver as `exceeded`, and the change needs a new approval (raise `occurrences` in a reviewed manifest change). Rule and path waivers cover the whole class within their glob. A waiver does not pin severity. It always has an approver, a reason, a creation date and an expiry at most 180 days later; a glob must contain at least one literal path segment, so a blanket ignore cannot be written. `*` and `?` stay within a path segment, `**` crosses directories. A waiver is in force from `created` to `expires` inclusive. Outside that window it is reported as `not_yet_valid` or `expired` and accepts nothing; one that matches nothing is reported `unused` so stale entries are visible. An invalid waiver is an invalid manifest (exit `3`).

Waivers live in the manifest, so **the manifest that decides a run must come from a revision the author of the change does not control**. In a pull request workflow, read it from the base revision and require review for changes to it. The example does this. The verdict records the policy digest, which covers thresholds and waivers.

## Export changed head lines

Generate a UTF-8, zero-context Git diff and pass it to the coverage scope command:

```bash
git diff --no-color -U0 -M BASE HEAD > change.diff
sarasec coverage scope --diff change.diff --head HEAD_SHA > changed-lines.json
```

Replace `BASE` and `HEAD` with the revisions used for the comparison. Use the full lowercase head commit ID as `HEAD_SHA` here and for `sarasec run --head` when gating on changed-line coverage. The JSON contains the optional revision, repository-relative head paths and inclusive line ranges. Deletions, binary changes, and unchanged renames contribute no head lines. The command exits 3 for incomplete or unsupported diff syntax.

## List stored findings

```bash
sarasec findings list --target demo-app --new-only
sarasec findings list --run-id RUN_ID --search "severity:high verification:verified src/"
```

Select one target or run ID. A target selects its latest stored report by run start time, skipping attempts that have no report. If two runs started in the same second, the one added later takes precedence. Each row shows the baseline relation, severity, verification status, module, rule, location and message. `--new-only` shows findings classified as `new`. Findings marked `regressed` or `unclassified` remain visible in the unfiltered list. The run header shows its status and baseline state so an empty list can be interpreted in context.

`--search` shares the [exact fields and free-text syntax from the TUI](TUI_DESIGN.md#exact-findings-filters). A search and `--new-only` must both match for a row to appear.

## Exports

```bash
sarasec export --run-id RUN_ID --format markdown   --out reports/report.md
sarasec export --run-id RUN_ID --format agent-json --out reports/fix-brief.json
sarasec export --run-id RUN_ID --format sarif      --out reports/sarasec.sarif
sarasec export --run-id RUN_ID --format summary                       # standard output
```

| Format | Content |
|---|---|
| `json` | The full run record, canonical key order |
| `markdown` | Verdict, modules, blocking violations, incomplete checks, findings table (first 200 rows), resolved debt, waivers, provenance |
| `sarif` | SARIF 2.1.0, one run per module, stable partial fingerprints, baseline state, waived findings as external suppressions |
| `agent-json` | Blocking findings as tasks with scope, observation, expected invariant, investigation hint, acceptance and re-check command, plus what is incomplete |
| `summary` | A screenful: verdict, blocking, incomplete, waivers not in force |

Exports decide nothing; they read the stored verdict. Text that originates in findings is neutralised in Markdown output and the agent brief marks those fields as untrusted data. `proven` in the brief is true only when a finding's verification status is `verified`: a tool result is not a proven vulnerability. A run stored before policy evaluation has no verdict and cannot be exported except as JSON. Only the file named by `--out` is written; an existing file needs `--force`, a symbolic link or directory is refused.

Pull-request reports include a re-check template for a manifest-based run. Check out the current base and head separately. Use the protected base manifest and regenerate its baseline report if the base changed. Substitute the checked-out revisions and generate a fresh zero-context diff for those revisions. The template uses the same workspace paths as the GitHub Actions example.

## Local SQLite state

Use `sarasec state check` to verify the schema version, required schema objects, SQLite structure, and foreign-key references in the existing local database. It opens the database read-only and exits with code `3` if the database is absent, unreadable, or fails the check. SQLite may create `-wal` and `-shm` bookkeeping files and needs a writable directory if those files are absent. See [SQLite's read-only WAL behavior](https://sqlite.org/wal.html#read_only_databases).

Use `sarasec state backup --out backups/sarasec.db` to save a consistent snapshot, including committed WAL entries. The command publishes a new file in a directory that supports hard links and refuses collisions with an existing database or SQLite sidecar. The backup contains local target and plugin settings, stored reports, and triage history. Verify a backup in place with `sarasec state check --database backups/sarasec.db`. To browse its reports, copy the backup to a separate directory as `sarasec.db` and point `SARASEC_HOME` at that directory.

### Recover local state from a backup

Use a standalone file created by `sarasec state backup`. From the workbench checkout, verify the snapshot, copy it into a new state directory, and verify the copy before switching the current shell. The examples use `backups/sarasec.db` as the snapshot path and `sarasec-restored` under your home directory. Choose a fresh directory name if that one already exists.

On a POSIX shell:

```bash
backup_dir="$PWD/backups"
restored_state="$HOME/sarasec-restored"
uv run --locked sarasec state check --database "$backup_dir/sarasec.db" &&
  mkdir -m 700 "$restored_state" &&
  SARASEC_HOME="$backup_dir" uv run --locked sarasec state backup --out "$restored_state/sarasec.db" &&
  uv run --locked sarasec state check --database "$restored_state/sarasec.db" &&
  export SARASEC_HOME="$restored_state" &&
  uv run --locked sarasec targets list &&
  uv run --locked sarasec runs list
```

On PowerShell:

```powershell
& {
    $ErrorActionPreference = "Stop"
    $backupDirectory = Join-Path (Get-Location).Path "backups"
    $backup = Join-Path $backupDirectory "sarasec.db"
    $restoredState = Join-Path $HOME "sarasec-restored"
    $restoredDatabase = Join-Path $restoredState "sarasec.db"
    uv run --locked sarasec state check --database $backup
    if ($LASTEXITCODE -ne 0) { throw "The backup failed its integrity check." }
    New-Item -ItemType Directory -Path $restoredState | Out-Null
    $previousHome = $env:SARASEC_HOME
    try {
        $env:SARASEC_HOME = $backupDirectory
        uv run --locked sarasec state backup --out $restoredDatabase
        if ($LASTEXITCODE -ne 0) { throw "The backup copy failed." }
    } finally {
        $env:SARASEC_HOME = $previousHome
    }
    uv run --locked sarasec state check --database $restoredDatabase
    if ($LASTEXITCODE -ne 0) { throw "The copy failed its integrity check." }
    $env:SARASEC_HOME = $restoredState
    uv run --locked sarasec targets list
    uv run --locked sarasec runs list
}
```

Target manifests and plugin packages retain their recorded paths. Register them at their current locations if they moved. To keep using the recovered state in new shells, set `SARASEC_HOME` to its directory there as well. If a backup fails the check, try an earlier snapshot. If no valid snapshot is available, start with a fresh state directory and register the targets and plugins again.

### Run retention

`sarasec runs prune --target demo-app --keep 20` previews how many older entries would be removed. Add `--apply` to recalculate retention against the current local database and delete the older entries. Omit `--target` to keep the same number of runs per target. Retention counts finished attempts and any interrupted attempts that were recovered. Entries still marked `running` stay in the database until the run finishes or a subsequent scan recovers them. Deleting a run also removes its findings and triage records. Export any reports or stored baselines you need before applying retention.

## GitHub Actions

With no `--context` flag, CLI planning and runs default to `pull_request` when the CI environment identifies a PR job. The example passes the context explicitly.

[`examples/ci/github-actions.yml`](../examples/ci/github-actions.yml) is a pull request workflow: it checks that both checkout HEADs match the PR event before scanning, scans the base revision, scans the head against that baseline with a zero-context Git diff, and exports and uploads the reports. With `integrations.github_feedback: {mode: "on"}` the run appends its verdict to the job summary. In GitHub Actions it also emits up to ten inline errors for policy blockers with a usable file and line in the matching repository checkout. Pass `--head` with the Actions revision or the pull request head. Git 2.46 or newer verifies the checkout and matches each source file to its committed blob before annotation. Annotations contain the file, line range, and a fixed message. Both outputs are best effort and leave the verdict and JSON stdout intact. [GitHub Actions workflow commands](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#setting-an-error-message) The workflow is read-only, runs untrusted code without privileges, never uses `pull_request_target`, and takes policy and waivers from the base revision. Adapt the example for your repository. Restrict the trigger to protected base branches and pin every action to a commit SHA. GitHub runs the `pull_request` workflow from the PR merge commit. Require approval for changes to the workflow and manifest, or enforce the gate from a separately controlled workflow. [GitHub workflow event behavior](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target#risks-of-pull_request_target)

## Known limitations

- The baseline is a report produced by a job you control. SaraSec verifies it is intact and describes the base revision, not who made it.
- A baseline must come from compatible tools. After upgrading a scanner, a plugin or a plugin's settings, the first run against an older baseline is `incomplete` until the baseline is regenerated.
- Without `--diff`, one occurrence that is replaced by a textually identical finding elsewhere in the same file cannot be told from a move. Supply the line diff (the example does) to close that. The fingerprint is not built from source text, because the bundled checks report none.
- Rename mapping needs the git diff or rename list; without it a moved file's findings are `new`.
- A plugin check that reports 1000 findings, the most the host accepts, is `incomplete` because it may have been cut. It cannot pass, and it cannot serve as a baseline for that module. Reduce the findings at the source. A check with exactly 1000 genuine findings is also treated this way.
- GitHub feedback uses the existing Actions job and creates no separate GitHub check run.

## Shareable run summary

Use `sarasec export --run-id RUN_ID --format run-summary` to produce a version 1 JSON
artifact with target and repository identifiers, run ID, commit hash when present, scan report digest,
recorded run status, completion time in Unix seconds, and total module and finding counts.
It contains no paths, rule IDs, findings, scanner names, messages, evidence, or advice.
The source report's digest and integrity seal must validate. The summary reflects the
stored result and carries no proof of who produced it or whether policy was approved.

The coordinator storage layer is separate from the local run history. It keys summaries by
target, repository, and run ID. An identical retry keeps its original expiry, and a report with
the same run ID and a different summary is rejected while the first is retained. Expiry is
based on the coordinator's receipt time. Reads hide expired rows, and new uploads and
maintenance pruning remove expired rows and clear their content from the active database. The per-project cap rejects excess uploads.
