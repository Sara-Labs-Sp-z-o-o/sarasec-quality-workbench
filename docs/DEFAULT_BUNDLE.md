# Default bundle: quality and security checks

> **Status: implemented (E-BPR03 quality, E-BPR04 security), host API 1.1.** The bundle is two first-party plugin packages: `org.sarasec.quality` with six independently configurable checks, and `org.sarasec.security` with three (see [Security checks](#security-checks)). They are shipped with SaraSec but are ordinary plugins: it is registered, digest-pinned, sandboxed and judged by the same host as any other package, and it grants itself nothing. Its findings are judged by the host policy like any other ([CI, baselines and policy](CI_AND_BASELINES.md)).

Each check takes over an existing built-in module key through a registered alias, so manifests, profiles and the `quality.*` keys keep working unchanged. Until the bundle is registered those keys have no adapter and report `incomplete`, as before.

| Check | Alias | Evidence | Coverage reported |
|---|---|---|---|
| `org.sarasec.quality/ruff` | `quality.ruff` | Runs Ruff from the host `PATH` with the target's own configuration | Files Ruff would check (`--show-files`) |
| `org.sarasec.quality/mypy` | `quality.mypy` | Runs mypy from the host `PATH` with the target's own configuration | Source files mypy reports as checked |
| `org.sarasec.quality/typescript` | `quality.typescript` | Ingests `tsc --noEmit --pretty false --listFiles` output | Project source files in the listing |
| `org.sarasec.quality/eslint` | `quality.eslint` | Ingests `eslint --format json` output | Files ESLint reports as linted (ignored files excluded) |
| `org.sarasec.quality/tests` | `quality.tests` | Ingests JUnit XML (pytest `--junitxml`, Vitest, Playwright and others) | Tests that actually ran |
| `org.sarasec.quality/coverage` | `quality.coverage` | Ingests coverage.py JSON, Cobertura XML or LCOV | Measured lines |

## Install, upgrade and remove

```bash
uv run sarasec plugins bundle list      # packages, whether they match their lock, registration
uv run sarasec plugins bundle add       # register, pinned to the digest this release ships
uv run sarasec plugins bundle add --upgrade
uv run sarasec plugins remove org.sarasec.quality   # or org.sarasec.security
```

`bundle add` reads `src/sarasec/bundle/bundle.lock.json`, refuses any package whose contents differ from its locked digest, and registers through the normal pinned-digest path. It downloads nothing and runs no plugin code. Registration enables nothing: a check runs only when a profile selects its key. After upgrading SaraSec the registered digest no longer matches the shipped package, the plugin shows as `digest_mismatch` and its checks are `incomplete` until `bundle add --upgrade` is run. Removing the registration keeps stored reports; the aliased keys then have no adapter again.

## Security checks

The package `org.sarasec.security` takes over `security.secrets`, `security.dependencies` and `security.sast` the same way. Registration is shared with the quality package (`bundle add` registers both) and enables nothing.

| Check | Alias | Evidence | Coverage reported |
|---|---|---|---|
| `org.sarasec.security/secrets` | `security.secrets` | Runs TruffleHog offline and unverified: `trufflehog filesystem --json --no-verification --no-update` | Chunks TruffleHog reports as scanned |
| `org.sarasec.security/dependencies` | `security.dependencies` | Ingests an OSV-Scanner JSON report from the target's CI | Packages listed in the report |
| `org.sarasec.security/sast` | `security.sast` | Runs Semgrep offline with the rule pack shipped in the package | Files Semgrep reports as scanned |

```bash
osv-scanner scan source --all-packages --format json --output reports/osv.json -r .
```

```yaml
plugin_checks:
  org.sarasec.security/dependencies:
    mode: gate
    settings: {reports: [reports/osv.json]}
  org.sarasec.security/secrets: {mode: gate, settings: {paths: [src]}}
```

- **Secrets are never kept.** TruffleHog prints the secret in four output fields. The check reads only the detector name and the file and line, so a finding says "possible Github credential in this file (unverified)" and the stored report, exports and baselines never hold the value. A test with a synthetic token proves it for the real tool. The network is denied, so nothing is verified live: findings are `high` severity with `medium` confidence. Rotate a detected credential, then remove it from history.
- **OSV-Scanner needs the network, the plugin has none**, so the check reads the report your CI produced. The report must come from `--all-packages`: without it OSV lists only vulnerable packages, and a clean scan cannot be told from a scan of nothing. A report that lists no packages is `incomplete`. A malformed vulnerability or group entry makes the report an `error`; it is never skipped. One finding is created per advisory group (an advisory and its aliases count once), pointing at the lockfile, with the fixed versions as guidance. Severity comes from the CVSS score OSV reports, else the database's named severity. The report carries no tool version, so its digest is recorded as `osv-reports`.
- **Semgrep runs with SaraSec's own rule pack only** (`rules/sarasec-sast.yaml`, ten narrow rules): shell and `eval` injection, SQL built from strings, JWTs decoded without verification, disabled TLS verification, credentials passed to logging calls, and dynamic `child_process.exec` and `innerHTML`. No registry rules are fetched, metrics and the version check are off, and matched source lines are never copied into findings. The rule file is part of the package digest, so changing a rule is a new plugin build and a new baseline, never a silent ruleset change. Each rule has a positive and a negative synthetic fixture under `tests/fixtures/sast`, checked with `semgrep --test`. Semgrep honors `.gitignore` and `.semgrepignore`. Any scan warning (a syntax error, a timeout, a partially parsed file) means something was not fully examined, so the module is `incomplete` with its findings kept; a scan error is an `error`.
- **Pinned versions.** The checks support TruffleHog 3.x and Semgrep 1.x; another major version is `incomplete` (nothing was verified), not parsed on assumptions. The host does not enforce the descriptor's tool constraints, so the check does. Verified against trufflehog 3.99.8, semgrep 1.185.0 and the osv-scanner 2.7.1 report format.

Settings: `paths` (`secrets`, `sast`) limits the scan to repository-relative paths; `reports` (`dependencies`) names the OSV JSON files, with the same path rules and `ci_artifact_ingest` switch as the other report-based checks.

Limitations specific to the security checks:

- Secrets are not verified, so a revoked or example credential is reported like a live one. Policy can still gate on it; there is no verified/unverified distinction beyond severity and confidence.
- Dependency results are as old as the report; the check cannot tell when the advisory database was queried. Unmatched ecosystems or lockfiles OSV does not support are absent from the report, and therefore from the coverage.
- The rule pack is deliberately small. It is not a complete SAST ruleset, the "auth and ownership indicators" are limited to JWT verification and TLS verification, and Semgrep's constant folding means a command built only from known constants is not flagged. A clean result means these ten rules found nothing in the files scanned.
- Semgrep and TruffleHog run in the host's `PATH` and Python environment; their own versions are recorded, their configuration files in the target are not read (Semgrep is given only the shipped rules).

## Producing the inputs

Ruff and mypy (quality) and TruffleHog and Semgrep (security) must be on the `PATH` of the process running `sarasec`. Their results depend on the environment they run in: mypy sees only the packages installed next to it, so imports from the target's own dependencies are reported (`import-not-found`) rather than hidden unless they are installed there.

The report-based checks read files the target's own CI already produced. Run the commands from the repository root so that relative paths match the checkout:

```bash
tsc --noEmit --pretty false --listFiles > reports/tsc.txt
eslint --format json --output-file reports/eslint.json .
pytest --junitxml=reports/junit.xml
coverage json -o reports/coverage.json          # or coverage xml / lcov output
```

SaraSec never executes the target's test, compiler or lint commands. `tsc` output is not ESLint output: the ESLint check refuses it, the TypeScript check refuses ESLint's format, and a type check never satisfies `quality.eslint`.

## Configuration

Settings go in the manifest under `plugin_checks`, keyed by `<plugin-id>/<check-id>`. They are validated against the descriptor when a plan is built (invalid values are exit code 3).

```yaml
plugin_checks:
  org.sarasec.quality/tests:
    mode: gate
    settings: {reports: [reports/junit.xml]}
  org.sarasec.quality/coverage:
    mode: audit
    settings:
      reports: [reports/coverage.json]
      min_line_percent: 80
      critical_paths: ["src/core/**"]
      min_critical_percent: 90
  org.sarasec.quality/eslint:
    mode: audit
    settings: {reports: [reports/eslint.json]}
  org.sarasec.quality/mypy:
    mode: audit
    settings: {paths: [src]}
```

| Setting | Checks | Meaning |
|---|---|---|
| `paths` | `ruff`, `mypy` | Repository-relative paths to check. Empty uses the tool's own configuration. |
| `reports` | `typescript`, `eslint`, `tests`, `coverage` | Repository-relative paths or globs (`*`, `?`, `**`). At most 16 patterns, 32 files, 8 MiB each. |
| `min_line_percent` | `coverage` | Declared minimum total line coverage; `0` declares none. |
| `critical_paths`, `min_critical_percent` | `coverage` | Globs that need their own minimum; a pattern with no data in the reports is a finding. |

Report paths must stay inside the checkout. Absolute paths, `..`, symbolic links and special files are refused. When `integrations.ci_artifact_ingest` is `off`, the four report-based checks are planned as `not_configured` and are `incomplete` in a run.

## What each outcome means

| Situation | Module status |
|---|---|
| Tool or report parsed, units analyzed, no findings | `passed` |
| Findings, units analyzed | `findings` (in gate mode, new or regressed findings block and findings with no usable baseline make the run `incomplete`) |
| Tool not on `PATH`, no report configured, a configured report missing | `incomplete` |
| Zero units analyzed: Ruff found no files, no tests discovered, every test skipped, a tsc report without `--listFiles`, an empty ESLint or coverage report | `incomplete`, with the reason shown |
| Report in the wrong format, malformed or oversized input, tool failure, timeout, unrecognized tool output | `error` |

Partial evidence keeps its findings: a tsc report without a listing still reports its diagnostics, but cannot be green. One missing report among several makes the whole check `incomplete`. Tests: a failure (`test.failed`) and a setup or collection error (`test.error`) are separate rules, and a test reported more than once in one report with mixed outcomes, or carrying a runner's retry markers, is `test.flaky`. The same test failing in one report and passing in another (for example two operating systems) is a failure, not flakiness.

## Provenance

Every module result records the plugin ID, version, package digest, check ID, effective-configuration digest and host API version, and findings carry the check ID as their engine. The tool version is recorded where the tool prints it (Ruff, mypy, tsc `Version` lines, coverage.py). For report-based checks `scanner_versions` also holds an input identity such as `junit-reports: sha256:...`, a digest of the exact report files read, so the same reports give the same report digest and a changed report does not. Ruff and mypy also record which configuration file they read, with a short digest, in the coverage detail.

## Safety and data flow

Checks run through the host's bounded runner: the target checkout is the working directory and is not writable, the network is denied, the environment is scrubbed and time and output limits apply. They are written against the standard library only, so the bundle adds no dependencies. Tool output and report content are untrusted: they are parsed strictly, bounded, stripped of control characters and redacted by the host, and never executed or used as commands. XML reports with a DTD or entity declarations are refused. Findings are capped at 1000 per check; the check says so, and the host reads any result at the cap as `incomplete` so a cut result can never pass or serve as a baseline.

The limits of the sandbox in [the plugin standard](PLUGIN_STANDARD.md#host-implementation-status-host-api-11) apply unchanged. In particular a plugin is not confined to reading the target, and Windows is refused because no sandbox exists there.

## Known limitations

- `tsc`, ESLint and the target's test commands are not run directly; only their reports are read. A report carries no proof of when or from which revision it was produced, so a stale report reads as current. Only the digest of what was read is recorded.
- Paths in reports from another machine are mapped onto the checkout by stripping the checkout prefix or by the longest matching suffix that is a real file. A path that cannot be placed is not invented: coverage still counts it, and other findings point at the report instead.
- Coverage is line coverage. Branch coverage and changed-line coverage are not evaluated. Findings are compared with a baseline by the policy, but coverage is not gated on its change. Coverage never shows that tests are meaningful.
- Flaky detection recognizes duplicate results within one report and the retry markers some runners write. It cannot see retries a runner does not report.
- Ruff's and mypy's version constraints are not enforced by the host, and mypy runs in the host's Python environment.
- Ruff and mypy severities are the bundle's own mapping, because the tools have none. Policy does not consume plugin severity.
- The license field of the descriptor is `UNLICENSED` until the project chooses one.
