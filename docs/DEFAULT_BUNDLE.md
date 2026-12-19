# Default bundle: quality and security checks

> **Status: implemented (E-BPR03 quality, E-BPR04 security, E-BPR06 structure, E-BPR07 containers and performance, E-BPR08 API contracts and authorization, E-BPR09 curated DAST and synthetic prompt tests, E-BPR10 PostHog snapshots and local advice receipts), host API 1.1.** The bundle is two first-party plugin packages: `org.sarasec.quality` with fourteen independently configurable checks (seven that run or read a tool or a CI report, and five that analyse the source itself, see [Structure and test-quality checks](#structure-and-test-quality-checks) and [Performance budgets](#performance-budgets)), and `org.sarasec.security` with eleven, including a read-only service health check, two offline advisory importers (PostHog and local model advice) and four dynamic checks that send requests to explicitly granted endpoints (see [Security checks](#security-checks) and [Dynamic API checks](#dynamic-api-checks)). They are shipped with SaraSec but are ordinary plugins: it is registered, digest-pinned, sandboxed and judged by the same host as any other package, and it grants itself nothing. Its findings are judged by the host policy like any other ([CI, baselines and policy](CI_AND_BASELINES.md)).

Each check takes over an existing built-in module key through a registered alias, so manifests, profiles and the `quality.*` keys keep working unchanged. Until the bundle is registered those keys have no adapter and report `incomplete`, as before.

| Check | Alias | Evidence | Coverage reported |
|---|---|---|---|
| `org.sarasec.quality/ruff` | `quality.ruff` | Runs Ruff from the host `PATH` with the target's lint configuration and disables automatic fixes and caching | Files Ruff would check (`--show-files`) |
| `org.sarasec.quality/mypy` | `quality.mypy` | Runs mypy with the target's own configuration | Source files mypy reports as checked |
| `org.sarasec.quality/typescript` | `quality.typescript` | Ingests `tsc --noEmit --pretty false --listFiles` output | Project source files in the listing |
| `org.sarasec.quality/eslint` | `quality.eslint` | Ingests `eslint --format json` output | Files ESLint reports as linted (ignored files excluded) |
| `org.sarasec.quality/tests` | `quality.tests` | Ingests JUnit XML (pytest `--junitxml`, Vitest, Playwright and others) | Tests that actually ran |
| `org.sarasec.quality/test_history` | Full plugin check ID | Compares indexed JUnit artifacts from one revision and execution environment | Comparable test cases |
| `org.sarasec.quality/coverage` | `quality.coverage` | Ingests coverage.py JSON, Cobertura XML or LCOV | Measured lines and optional branch counts |
| `org.sarasec.quality/changed_coverage` | Full plugin check ID | Ingests coverage.py JSON or LCOV with a changed head-line scope | Measured lines and changed-line coverage |
| `org.sarasec.quality/coverage_regression` | Full plugin check ID | Compares line coverage between two coverage.py JSON reports | Measured lines in a comparable file set |
| `org.sarasec.quality/performance_budget` | `quality.performance_budget` | Ingests Lighthouse JSON and pytest-benchmark JSON against declared budgets | Budgets judged |

## Try the offline artifact demo

From the SaraSec repository root, use the [checked-in synthetic target](../examples/targets/artifact-demo). It needs the workbench and its OS sandbox. On Linux, install bubblewrap and ensure user namespaces are available. Native Windows uses the [supported AppContainer path](WINDOWS_SCANS.md). The demo reads the bundled JUnit and coverage artifacts with network access denied.

```bash
uv sync --locked
uv run --locked sarasec plugins bundle add
uv run --locked sarasec plan --manifest examples/targets/artifact-demo/sarasec.yaml --profile fast --dry-run
uv run --locked sarasec run --manifest examples/targets/artifact-demo/sarasec.yaml --repo examples/targets/artifact-demo --profile fast
uv run --locked sarasec run --manifest examples/targets/artifact-demo/sarasec.yaml --repo examples/targets/artifact-demo --profile standard
```

Fast reads the JUnit report and shows one failing test. Standard also reads the LCOV report and shows 75% line coverage against an 80% floor and 50% branch coverage against a 75% floor. All three findings are recorded in audit mode, so the policy verdict passes when the checks complete. A missing report or unavailable sandbox produces an incomplete check.

Copy the ID printed after `run` in the standard output and substitute it for `RUN_ID` to view the verdict and findings as Markdown:

```bash
uv run --locked sarasec export --run-id RUN_ID --format markdown
```

## Install, upgrade and remove

```bash
uv run sarasec plugins bundle list      # packages, whether they match their lock, registration
uv run sarasec plugins bundle add       # register, pinned to the digest this release ships
uv run sarasec plugins bundle add --upgrade
uv run sarasec plugins remove org.sarasec.quality   # or org.sarasec.security
```

`bundle add` reads `src/sarasec/bundle/bundle.lock.json`, refuses any package whose contents differ from its locked digest, and registers through the normal pinned-digest path. It downloads nothing and runs no plugin code. Registration enables nothing: a check runs only when a profile selects its key. After upgrading SaraSec the registered digest no longer matches the shipped package, the plugin shows as `digest_mismatch` and its checks are `incomplete` until `bundle add --upgrade` is run. Removing the registration keeps stored reports; the aliased keys then have no adapter again.

## Security checks

The package `org.sarasec.security` takes over `security.secrets`, `security.dependencies`, `security.sast`, `security.containers_iac`, `security.authorization` and `security.api_contract` the same way. Registration is shared with the quality package (`bundle add` registers both) and enables nothing.

| Check | Alias | Evidence | Coverage reported |
|---|---|---|---|
| `org.sarasec.security/secrets` | `security.secrets` | Runs TruffleHog offline and unverified: `trufflehog filesystem --json --no-verification --no-update` | Chunks TruffleHog reports as scanned |
| `org.sarasec.security/dependencies` | `security.dependencies` | Ingests an OSV-Scanner JSON report from the target's CI | Packages listed in the report |
| `org.sarasec.security/sast` | `security.sast` | Runs Semgrep offline with the rule pack shipped in the package | Files Semgrep reports as scanned |
| `org.sarasec.security/containers_iac` | `security.containers_iac` | Runs `trivy config` offline over Dockerfiles and infrastructure files | Configuration targets Trivy examined, by type |
| `org.sarasec.security/authorization` | `security.authorization` | Sends the cases of a target-owned persona matrix to an isolated API and compares each response with the declared expectation | Cases that ran and were judged |
| `org.sarasec.security/api_contract` | `security.api_contract` | Runs Schemathesis 4.x against an OpenAPI file and an isolated synthetic API through a destination-checked proxy | Operations Schemathesis tested |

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
- **Semgrep runs with SaraSec's own rule pack only** (`rules/sarasec-sast.yaml`, ten narrow rules): shell and `eval` injection, SQL built from strings, JWTs decoded without verification, disabled TLS verification, credentials passed to logging calls, and dynamic `child_process.exec` and `innerHTML`. No registry rules are fetched, metrics and the version check are off, and matched source lines are never copied into findings. The adapter selects Eio's POSIX backend so Linux scans work while the sandbox continues to deny `io_uring` and host Unix sockets. The rule file is part of the package digest, so changing a rule is a new plugin build and a new baseline, never a silent ruleset change. Each rule has a positive and a negative synthetic fixture under `tests/fixtures/sast`, checked with `semgrep --test`. Semgrep honors `.gitignore` and `.semgrepignore`. Any scan warning (a syntax error, a timeout, a partially parsed file) means something was not fully examined, so the module is `incomplete` with its findings kept; a scan error is an `error`.
- **Trivy checks configuration, not images** (`security.containers_iac`, off by default). `trivy config` runs offline with its embedded checks over Dockerfiles, Kubernetes manifests, Terraform, CloudFormation, Helm and the other formats it recognises; `--skip-check-update` stops it fetching the check bundle, telemetry is off and the dependency, VCS and cache directories are skipped (say so in the coverage detail; a Dockerfile under `node_modules` is not examined). Images are not scanned, because that needs a registry and the network. `paths` lists files or directories; Trivy is run once for each and results are placed relative to the repository.
- **The target cannot hide a result from outside, and cannot hide one silently from inside.** The target's own `trivy.yaml` and `.trivyignore` are not read. Trivy does honour an inline `trivy:ignore` or `tfsec:ignore` comment in an examined file and that cannot be turned off, so each one is reported as a low severity finding of its own (`suppression/inline`, at the comment's line). Every examined file is scanned for them (up to 5000 files); a file that cannot be read, is not UTF-8 or is too large, or a scan that stops early, makes the result `incomplete` and is named, so a hidden check is never counted as covered. Keep a suppression that is justified as a waiver, where it is visible and expires.
- **Only what Trivy examined is claimed, and gaps are named.** Coverage is the examined targets, a file or a Terraform module directory (a file inside an examined module is not counted again), by the type Trivy gave them: `3 configuration target(s) examined (1 dockerfile, 2 kubernetes)`. A target with no Terraform never has Terraform coverage, and a checkout with no such file is `incomplete`. Trivy skips a file it does not recognise or cannot parse without a word, so the check also lists files that call themselves a Dockerfile or Containerfile (`Dockerfile-prod` is not recognised by Trivy) or Terraform and were not examined, and it reads Trivy's error log (an unloadable Terraform module is the usual one). Either makes the result `incomplete` with its findings kept. Other YAML or JSON that Trivy ignores or cannot parse is not detectable by name and is not listed. Terraform modules fetched from a remote source cannot be fetched without the network, so a target that uses them is `incomplete`.
- **No source is copied; identity is stable.** Trivy's report includes the matched source lines; they are never copied into a finding, as a Dockerfile `ENV` line can hold the credential a rule flags. A finding carries Trivy's rule id (such as `DS-0001`), message, file, line and resolution text. A Terraform finding is identified by its resource (`aws_s3_bucket.b`); where Trivy names none (Dockerfile stages, Kubernetes containers) repeated findings of one rule in one file are told apart by their order, so fixing one leaves the others, and moving lines changes nothing. Supports Trivy 0.x with report schema 2; anything else is `incomplete` or an `error`. Verified against Trivy 0.76.2.
- **Pinned versions.** The checks support TruffleHog 3.x, Semgrep 1.x and Trivy 0.x; another major version is `incomplete` (nothing was verified), not parsed on assumptions. The host does not enforce the descriptor's tool constraints, so the check does. Verified against trufflehog 3.99.8, semgrep 1.185.0, trivy 0.76.2 and the osv-scanner 2.7.1 report format.

Settings: `paths` (`secrets`, `sast`, `containers_iac`) limits the scan to repository-relative paths; `reports` (`dependencies`) names the OSV JSON files, with the same path rules and `ci_artifact_ingest` switch as the other report-based checks.

Limitations specific to the security checks:

- Secrets are not verified, so a revoked or example credential is reported like a live one. Policy can still gate on it; there is no verified/unverified distinction beyond severity and confidence.
- Dependency results are as old as the report; the check cannot tell when the advisory database was queried. Unmatched ecosystems or lockfiles OSV does not support are absent from the report, and therefore from the coverage.
- The rule pack is deliberately small. It is not a complete SAST ruleset, the "auth and ownership indicators" are limited to JWT verification and TLS verification, and Semgrep's constant folding means a command built only from known constants is not flagged. A clean result means these ten rules found nothing in the files scanned.
- A clean `containers_iac` result means Trivy's built-in checks found nothing in the configuration files it recognised and could parse. Terraform variables and files that are templates (for example Helm values without a chart) are only examined as far as Trivy can read them offline, and the name-based list of unexamined files covers Dockerfiles, Containerfiles and Terraform only.
- Semgrep, TruffleHog and Trivy run in the host's `PATH` and Python environment; their own versions are recorded, their configuration files in the target are not read (Semgrep is given only the shipped rules).

## React Doctor (trusted report)

`org.sarasec.quality/react_doctor` is an optional audit check. It imports the
JSON output of React Doctor **0.9.23** (schema 3) for one full React project
scan. It records analyzed files and stable rule IDs with locations. The reader
does not run Node.js, load project configuration, copy diagnostic text, or
use the React Doctor score. Missing evidence, partial scans, unsupported
versions, and scans over zero files are incomplete. Failed and contradictory
reports are errors. Only import reports you produced for the revision being
audited, since the JSON format does not authenticate the producer.

The [Linux producer example](../examples/react-doctor/) installs its tools from
a dedicated npm integrity lock, with lifecycle scripts disabled. Installing
the tooling uses npm's registry. Scanning is a separate operation inside
Bubblewrap with networking denied and the project mounted read-only. The
producer disables telemetry, score lookups, cache use, and dependency
supply-chain checks. It can read the project's React Doctor configuration,
so use a reviewed disposable snapshot containing one app and no credentials.
The producer requires Linux x86-64, a working distribution Bubblewrap, and
Node.js 22.13 or later (verified with Node.js 24.14.1).

From the SaraSec checkout:

```bash
npm --prefix examples/react-doctor ci --ignore-scripts --no-audit --no-fund
umask 077
examples/react-doctor/produce.sh /path/to/reviewed-project > /private/react-doctor.json
```

Check the producer's exit status before placing its JSON in the private
target checkout. The raw report can include compiler messages and source paths.
Keep the report out of Git and public artifacts. If it was produced from a
subdirectory, set `project_path` to that directory so file locations are
relative to the target checkout.

```yaml
profiles:
  frontend_review: [org.sarasec.quality/react_doctor]
plugin_checks:
  org.sarasec.quality/react_doctor:
    mode: audit
    settings:
      reports: [reports/react-doctor.json]
      project_path: packages/ui
integrations:
  ci_artifact_ingest: {mode: "on"}
```

## Structure and test-quality checks

Five more checks in `org.sarasec.quality` analyse the source directly instead of running or reading an external tool: they use only the Python standard library, need nothing on the `PATH`, and execute no target code, except `mutation_smoke`, which runs a test command you configure. Each takes over its built-in key.

| Check | Alias | Default | What it reports | Coverage reported |
|---|---|---|---|---|
| `org.sarasec.quality/complexity` | `quality.complexity` | off | Python functions over a limit for cyclomatic complexity, length or nesting depth | Files measured |
| `org.sarasec.quality/duplication` | `quality.duplication` | off | Identical runs of source lines in two or more places | Files compared |
| `org.sarasec.quality/architecture` | `quality.architecture` | audit | Violations of boundaries the target declares: forbidden imports, layers, cycles | Files whose imports were read |
| `org.sarasec.quality/test_integrity` | `quality.test_integrity` | audit | Tests that cannot fail or never run | Tests examined |
| `org.sarasec.quality/mutation_smoke` | `quality.mutation_smoke` | off, scheduled and manual runs only | Mutants of chosen modules that the tests still pass | Mutants tested |

All five treat anything they could not examine (a file that does not parse or is not UTF-8, a file over 1 MiB, more than 5000 files, a link or special file, a directory that could not be listed, a symbolic link to a directory) as `incomplete` with the reason, keeping the findings: they never report coverage for files they skipped. Symbolic links are never followed, and `.git`, `node_modules`, virtual environments and caches are not read.

```yaml
plugin_checks:
  org.sarasec.quality/architecture:
    mode: gate
    settings:
      forbidden: ["src/domain/** -> src/infra/**"]
      layers: ["src/api/**", "src/service/**", "src/db/**"]
      forbid_cycles: true
  org.sarasec.quality/complexity:
    mode: audit
    settings: {max_cyclomatic: 12, max_function_lines: 100, exclude: [src/generated]}
  org.sarasec.quality/mutation_smoke:
    mode: audit
    settings:
      targets: [src/pricing.py]
      test_command: ["python3", "-m", "pytest", "-x", "-q", "tests/test_pricing.py"]
      max_mutants: 30
      min_score_percent: 80
```

**Complexity.** Per function, from the syntax tree: cyclomatic complexity (1 plus each `if`, conditional expression, loop, `except` clause, `match` case, extra boolean operand and comprehension loop or condition), length in lines and nesting depth. A nested function is measured on its own and not added to its parent; lambda bodies are not counted. Limits are per target (`max_cyclomatic` 10, `max_function_lines` 80, `max_nesting` 4 by default). A function over a limit is one finding per measure, identified by function and measure rather than value, with severity rising from low (over the limit) to medium (twice) and high (three times), so the baseline treats a function that becomes markedly worse as a regression and a slightly worse one as unchanged. Only Python is measured; for TypeScript, ingest ESLint's complexity rules through `quality.eslint`.

**Duplication.** Compares source lines after collapsing whitespace. Comments, imports (including multi-line import lists), lines with no letters or digits and files marked as generated (`@generated`, `DO NOT EDIT`, `Code generated`) are left out, and names are not normalised, so it finds copies and not similar code. A block needs at least `min_lines` (12 by default) identical significant lines. Each location gets a finding that names the other locations, and its identity is the file and the start of the block, so growing a duplicate raises its severity (medium from three times the minimum) without making it a new finding. Tests are compared unless excluded, and Python, JavaScript and TypeScript files are read.

**Architecture.** SaraSec invents no rules. `forbidden` entries (`"from-glob -> to-glob"`), `layers` (outermost first; a file may import its own layer and later ones, never an earlier one) and `forbid_cycles` are verified against the import graph. With none declared the check is `incomplete`. Python module-level imports are followed (imports inside functions and under `if TYPE_CHECKING:` are ignored, `source_roots` adds import roots beside the repository root and `src`), as are relative TypeScript and JavaScript imports (`import type` ignored). `import()` and `require()` of a literal relative path count like any other import wherever they appear, so a lazy import does not break a cycle. Package names and tsconfig path aliases are not resolved; an import that does not resolve to a file in the checkout is external and never reported. `paths` and `exclude` choose whose imports are checked: an import into a file outside `paths` or inside `exclude` is still seen, and a rule side that matches no file is named in the coverage detail. Rule sides are files, directories or globs.

**Test integrity.** Static signs that tests cannot fail, each with a confidence, because a heuristic proves nothing: tests with no recognisable assertion (medium confidence; name your own helpers in `assertion_helpers`), empty tests, `assert True`, a broad `except` that does nothing, unconditional skips, non-strict `xfail`, files named like tests that define none, an all-skipped suite (high severity), suppression through `collect_ignore` or pytest `--ignore`/`--deselect`, and for JavaScript and TypeScript a committed `.only` (high severity, because the runner then skips every other test), skipped tests and test files with no `expect` or `assert`. No tests found is `incomplete`. A clean result does not show the tests are good, and coverage trends are judged by `quality.coverage` and the baseline, not here.

**Mutation smoke.** Mutation testing asks whether tests notice when code is wrong. This check breaks the configured Python `targets` one small change at a time (comparison swaps, `and`/`or`, `+`/`-`, `True`/`False`, an integer plus one, a removed `not`, a returned value replaced by `None`) and runs `test_command` against each copy; a mutant the tests still pass is a `survived` finding. Because it runs the target's own tests it is the one check that executes target code, so it is contained:

- It is off by default and offered only in `scheduled` and `manual` contexts, never in a local or pull request run.
- The checkout is never modified. Regular files are copied (no links, no VCS or dependency directories, at most 20 000 files and 256 MiB) into the host's private workspace, the only place the sandbox allows writes, and mutants are written there. The network is denied. Mutation smoke requires a supported macOS or Linux sandbox.
- The command is an argument list started without a shell from a bare program name found on `PATH` (a path, or a shell as the first element, is refused as a guard against mistakes; the sandbox, not that check, is what contains the tests). It runs in the copy, with the sandbox's `PATH`, so the tools it needs must be installed where `sarasec` runs.
- On Linux every process the test command starts is stopped before the next mutant runs, however it detached (on macOS best effort, see below): in a new session or process group, with a cleared environment, or by double-forking into a daemon. The check makes itself a child subreaper (`prctl(PR_SET_CHILD_SUBREAPER)`), so a descendant whose parent exits is adopted by the check and stays reachable by ancestry, which a test command cannot change. After each run every descendant that did not exist before it is killed and reaped, before the output pipes are drained, and a process that will not die is an `error`. Processes that were already running are left alone. This is a guarantee on Linux (`/proc` and `prctl`). **macOS has no equivalent, so there it is best effort, and the coverage detail says so.** A process orphaned on macOS is adopted by `launchd` and nothing ties it to the run, so the check looks for what the test command started by four signs, among processes of the same user that did not exist before the run: ancestry, watched while the command runs (an orphan seen earlier is still recognised by pid and start time); a hold on the pipes the command's output is read from, whatever else the process changed; a random tag added to the command's environment (inherited through a new session, a double fork, a `chdir` and closed descriptors, but not readable from Apple's own binaries such as `/bin/sleep`); and, for an orphan, a working directory inside the private copy the tests run in. A process that is created and orphaned between two observations, has closed the pipes, cannot show the tag and leaves the working directory is not found and may keep running after the check. If such a process still holds the pipes, the run is an `error` instead of waiting for it. On other platforms the check is an `error` that says so, instead of guessing that nothing is left running. The tool's process group is signalled only while the tool is still unreaped, so a recycled process ID cannot be hit.
- The tests must pass on the unmodified copy first, within `mutant_timeout_s`; if not the result is `incomplete`, since a failing or too slow suite cannot judge a mutant. Mutants are written as re-printed syntax trees, so the baseline is the re-printed code too, and a target path that contains a symbolic link is an error.
- Each run is limited by `mutant_timeout_s` and the whole check by `time_budget_s`; a mutant that makes the tests hang is killed and counts as caught (the coverage detail says how many were caught by timeout), but a test command that floods its output proves nothing and is never counted as a catch. A mutant starts only if its timeout still fits in the budget. If any selected mutant was not run (budget), could not be generated or was not judged (output flood), the result is `incomplete`: the findings and the score so far are kept, coverage is not reported. Mutants are numbered in source order and spread evenly up to `max_mutants`, so the same code gets the same mutants.
- Docstrings, annotations, `assert` statements and lines marked `# pragma: no mutate` are never mutated. Some surviving mutants change nothing observable (equivalent mutants), so findings are medium confidence, and `min_score_percent` declares a per-target minimum share of killed mutants (a shortfall is a high severity finding). A score is a sample from the tested mutants, not a measure of the whole suite.

Settings, besides the ones in the example: `paths` and `exclude` (all but `mutation_smoke`) take repository-relative files, directories or globs; `min_lines` (`duplication`), `max_nesting` (`complexity`), `source_roots` (`architecture`), `assertion_helpers` (`test_integrity`) and `mutant_timeout_s`, `time_budget_s` (`mutation_smoke`) are described in each check's descriptor (`sarasec-plugin.yaml`); `sarasec plugins config <plugin-id>/<check-id>` validates settings and prints the effective values.

## Performance budgets

`org.sarasec.quality/performance_budget` (`quality.performance_budget`, off by default) runs no browser and no benchmark. It reads JSON the target's CI produced, Lighthouse (`lighthouse --output json`, one file per run) and pytest-benchmark (`--benchmark-json`), and judges it against budgets the target declares. No threshold is invented, and with no reports or no budgets the check is `incomplete`.

```yaml
plugin_checks:
  org.sarasec.quality/performance_budget:
    mode: audit
    settings:
      reports: [reports/lighthouse-*.json, reports/bench.json]
      form_factor: mobile
      budgets:
        - largest-contentful-paint <= 2500
        - total-blocking-time <= 200
        - performance-score >= 90
        - bench:tests/test_pricing.py::test_quote <= 0.002
```

A budget is `<metric> <= <number>` or `<metric> >= <number>`. The metric is a Lighthouse audit id with a numeric value (in the audit's own unit, for example milliseconds or bytes), `performance-score` (the performance category score as 0-100) or `bench:<fullname>` (a pytest-benchmark test, in seconds).

- **Interpreted, not compared raw.** Several runs of one metric (several Lighthouse reports of one page) are reduced to their median, so one outlier does not fail a budget. Identical copies of a report are one run, not several. A benchmark is judged by its reported median and carries its round count. Confidence says how far to trust a finding: `low` below `min_samples` samples (three by default; with `min_samples: 1` a single judged run can carry medium confidence and block a gate), `medium` when the samples differ by more than a quarter of the median (or no spread is known), `high` otherwise. Severity grows with the excess: low under 25% over the budget, medium up to double, high from double. A budget limit must be a finite number up to 1e15. A metric needs `min_samples` samples (default 3) before its budget is judged: with fewer, an exceeded budget is still reported (low confidence) but the result is `incomplete`, so a single run can neither pass nor fail a gate on its own. A Lighthouse page that has no value for a budgeted metric is also named and leaves the result `incomplete`, instead of being covered by the other pages.
- **No cross-environment or cross-page comparison.** Lighthouse reports are grouped by page (the final URL without credentials, query values or fragment; a short digest of the query keeps `/shop?page=fast` and `/shop?page=slow` apart, and appears in the output as `[query 1a2b3c4d]` without revealing the query) and each page is judged against the budget on its own, so a slow checkout page is not averaged away by a fast home page. Reports of one page must share an environment: Lighthouse major version, form factor, throttling method and the CPU, latency and throughput throttling settings; benchmarks must share the machine (system, architecture, processor, CPU brand, Python implementation and version; the host name is ignored, as CI runner names change). Otherwise the budget is not judged and the result is `incomplete`, never an average of unlike numbers. `form_factor` (`mobile` or `desktop`) limits Lighthouse reports to one; the others are excluded and counted in the coverage detail. Budgets are absolute numbers: the target is responsible for calibrating them to the machine class that produces the reports. A digest of the environments seen is recorded in the run's scanner versions next to the digest of the reports.
- **Honest coverage.** The budgets judged are the coverage. A budget with no measurement in any report (a metric Lighthouse could not compute, a benchmark that was not run) is named in the reason and the result is `incomplete`, with the findings of the other budgets kept. A Lighthouse report that records a runtime error is an `error`.
- **Stable identity.** A finding is identified by the metric, the page and the budget. Neither the measured value nor the name of the report is part of it (the finding's path is the fixed `<performance-reports>`, and the message names the reports used), so a metric that gets slightly worse is the same finding and a baseline treats it as unchanged, even when reports are named by date; the severity carries the size of the regression.

## Producing the inputs

On macOS and Linux, put Ruff, mypy, TruffleHog, Semgrep and Trivy on the `PATH` of the process running `sarasec`. Mypy resolves imports against its installed environment. On Windows, put the supported scanner executables on the trusted search path and install mypy in SaraSec's Python environment. Windows stages mypy and resolves imports from the checkout and its staged type information. See the [Windows guide](WINDOWS_SCANS.md) for the exact prerequisites.

The report-based checks read files the target's own CI already produced. Run the commands from the repository root so that relative paths match the checkout:

```bash
tsc --noEmit --pretty false --listFiles > reports/tsc.txt
eslint --format json --output-file reports/eslint.json .
pytest --junitxml=reports/junit.xml
lighthouse https://staging.example.org --output json --output-path reports/lighthouse-1.json   # repeat for several runs
pytest --benchmark-json=reports/bench.json
coverage json -o reports/coverage.json          # or coverage xml / lcov output
```

The TypeScript reader accepts JSON module paths in the compiler listing without
counting them as TypeScript source files. Use absolute paths or prefix relative
paths with ./ when the first directory or filename contains spaces. The reader
rejects ambiguous lines to avoid treating compiler failure messages as files.


SaraSec never executes the target's test, compiler or lint commands. `tsc` output is not ESLint output: the ESLint check refuses it, the TypeScript check refuses ESLint's format, and a type check never satisfies `quality.eslint`.

## Dynamic API checks

`authorization` and `api_contract` are the only checks of the bundle that send network traffic, and both are `off` until a profile selects them. They run against an API the target declares as an isolated or staging fixture. There is no `production` environment to declare: the enumeration has only `isolated_test` and `staging`, and the host grants nothing outside the environments a manifest both declares and allows. This is a control on what the manifest declares, not a verification: nothing can tell that a host listed under `staging` is not a production service, so list only hosts you are entitled to test, and keep `allow_unsafe_methods` off for `staging`.

### What the host grants

A check that requests network access runs only when all of these hold, otherwise it is planned as `skipped` with the reason, and a run that skipped it is `incomplete` (CLI exit code 2):

- `execution.network` is `allowed`;
- the context is not `pull_request`, and the environment does not say the job belongs to a pull request or merge request (`GITHUB_EVENT_NAME=pull_request*` or `merge_group`, GitHub PR refs, `CI_MERGE_REQUEST_IID`, `CI_PIPELINE_SOURCE=merge_request_event`, `CHANGE_ID`, `BITBUCKET_PR_ID`, or CircleCI's `CIRCLE_PULL_REQUEST`, `CIRCLE_PULL_REQUESTS`, `CIRCLE_PR_NUMBER`), because the context is chosen by the caller;
- CI context is confirmed: detected CI jobs fail closed unless they identify GitHub Actions and a supported non-PR `push`, `schedule` or `workflow_dispatch` event with no conflicting provider markers. Missing/unknown events, generic `CI` flags and CircleCI jobs without PR metadata are refused. Local invocations with no CI markers remain supported. Absence of a CircleCI PR variable does not prove a non-PR job because availability depends on its VCS integration;
- `network_tests.allowed_hosts` is not empty;
- at least one environment is declared in `target.environments` and also listed in `network_tests.allowed_environments`.

```yaml
execution: {network: allowed}
target: {environments: [isolated_test]}
network_tests:
  allowed_environments: [isolated_test]
  allowed_hosts: ["127.0.0.1:8080"]   # host or host:port; no port means the scheme default
  # unreachable_hosts: []             # optional: listed hosts a check may fail to reach on purpose
  max_requests: 500
  max_duration_seconds: 120
  max_concurrency: 1
plugin_checks:
  org.sarasec.security/authorization:
    mode: gate
    settings: {base_url: "http://127.0.0.1:8080"}
```

The grant (environments, hosts and budgets) is handed to the check in the `SARASEC_NETWORK_GRANT` environment variable and enforced by the host (next section). The TUI can launch the bundled service health check after you review its destination and confirm the request. Other network-enabled checks use the CLI.

### What the host enforces

The sandbox leaves a granted check no network at all. Its only way out is an HTTP proxy that the host runs, named by `SARASEC_EGRESS_PROXY`, and the host decides every connection there, whatever the check does:

- the destination must be in `network_tests.allowed_hosts` (host and port; no port means 80 and 443). A direct connection to a listed host, to any other address, over IPv6, UDP, DNS or a Unix socket fails inside the sandbox;
- the host resolves the name itself, requires every address it returns to fit the granted environments (`isolated_test` accepts only loopback and private addresses, `staging` only global ones; unspecified, multicast, link-local, reserved, Teredo and cloud-metadata addresses are never accepted, and IPv4 addresses embedded in IPv4-mapped or 6to4 forms are judged as the IPv4 address) and connects to the address it checked, so DNS rebinding changes nothing;
- the request budget (one per plain request or per CONNECT reservation, with at most one HTTPS request forwarded per CONNECT), the run time and the concurrency of `network_tests` apply, each upload is capped at 1 MiB and each download at 16 MiB (there is no total byte budget, so the request budget bounds the volume), redirects are not followed and a plain connection carries one request. A request whose target cannot be reached makes the run `incomplete`, unless the target's manifest lists that host in `network_tests.unreachable_hosts` (a check that tests unreachable endpoints on purpose needs it; the plugin cannot grant itself that). A check may narrow its environment per request (`X-Sarasec-Environment`) but never widen it;
- every request must carry a per-run secret (the login in `SARASEC_EGRESS_PROXY`). On macOS the sandbox needs a loopback port, which other local processes could reach; without the secret they get nothing, and cost the run nothing;
- a check is `incomplete` when the host refused a connection outside the grant (not listed, address, environment, over a cap), stopped it at a budget, or cut a response or request short (over a cap, silent upstream, run time over), even if the check's own output looks clean. Malformed requests and busy replies are visible to the check but do not make it incomplete.

The dynamic scanners in this section run on macOS (`sandbox-exec`) and Linux (bubblewrap with working user namespaces). The first-party [service health check](WINDOWS_SCANS.md#scoped-service-health-checks) also supports Windows. When a check has no supported sandbox, planning reports `blocked_network` and execution refuses the grant. On macOS two loopback ports are reserved per run for the relay and for the contract check's own proxy; on Linux the check sits in an empty network namespace.

### What the check enforces

On top of that, the bundle applies check-specific rules in `_net.py`, which both dynamic checks use for every request they send themselves (the contract check's third-party client goes through a local proxy that applies the same rules, see below). The requests then travel through the host's broker:

- the `base_url` must name a listed host and port, with no credentials, query or fragment;
- every connection resolves the name again, requires every address it returns to be acceptable, and connects to one of them (in resolver order, so a dual-stack `localhost` works against an IPv4-only fixture). If a target that was acceptable later resolves somewhere forbidden, the run stops with the findings so far and is `incomplete`. `isolated_test` accepts only loopback and private addresses, `staging` only global ones; unspecified, multicast, link-local, reserved, Teredo and cloud-metadata addresses (AWS, Azure, Alibaba, Oracle) are never accepted, and IPv4 addresses embedded in IPv4-mapped or 6to4 forms are judged as the IPv4 address;
- redirects are never followed, request bodies are capped at 16 KiB, responses at 1 MiB, and each request has a 10 s timeout;
- the request and time budgets of `network_tests` apply, and three consecutive failures stop the check (circuit breaker);
- only `GET`, `HEAD` and `OPTIONS` are sent unless `allow_unsafe_methods` is set.

A refusal is an `error` for the check, not a finding. Request budget, time budget or breaker stops are gaps: coverage is reported as zero with the reason, findings found so far are kept, and the module is `incomplete`.

### `authorization`: ownership and persona tests

The target owns a JSON file (`sarasec-authorization.json` by default) declaring personas (named header sets, usually synthetic bearer tokens) and cases:

```json
{
  "version": 1,
  "personas": {
    "alice": {"headers": {"Authorization": "Bearer alice-token"}},
    "bob": {"headers": {"Authorization": "Bearer bob-token"}},
    "anonymous": {"headers": {}}
  },
  "cases": [
    {"id": "alice-reads-own", "persona": "alice", "method": "GET", "path": "/orders/1", "expect": "allow"},
    {"id": "bob-reads-alice", "persona": "bob", "method": "GET", "path": "/orders/1", "expect": "deny", "kind": "ownership"},
    {"id": "anon-reads", "persona": "anonymous", "method": "GET", "path": "/orders/1", "expect": "deny", "kind": "authentication"}
  ]
}
```

`allow` means a 2xx response and `deny` means 401, 403 or 404; a case can override this with `status`. `kind` is `ownership`, `role` or `authentication` and selects the rule:

| Rule | Raised when | Severity |
|---|---|---|
| `authorization/bola` | an `ownership` case that must be denied is allowed | high |
| `authorization/privilege-escalation` | a `role` case that must be denied is allowed | high |
| `authorization/missing-authentication` | an `authentication` case that must be denied is allowed | high |
| `authorization/unexpected-denial` | a case that must be allowed is denied | medium |
| `authorization/unexpected-response` | any other status than expected (for example a 5xx) | medium |

A `deny` case passes on 401, 403 and 404 alike, so a persona that holds credentials and is denied somewhere must also be answered with a 2xx by an `allow` case: otherwise the run is `incomplete`, because the denial may only mean an expired token or a mistyped route. The observed response is what counts, so an `allow` case that is declared to accept 401 is not a working credential. A case without credentials defaults to kind `authentication`, one with credentials to `ownership`. A finding's identity is the case, persona and location, never the observed status, so it matches its baseline when the response changes. Credentials never appear in findings. Coverage is the cases that ran; a case that could not run (refused, budget, unreachable) makes coverage zero with the reason. Cases with unsafe methods are refused unless `allow_unsafe_methods` is set, and then the fixture must be disposable. A case may declare a `cleanup` request that is sent after it; it must answer 2xx, otherwise the run is `incomplete` because the fixture may have been left changed. A cleanup that is genuinely idempotent on a missing resource says so with `"accept": [404]` (a restore that answers 404 did not restore anything).

### `api_contract`: Schemathesis

The check runs Schemathesis from the host `PATH`, pinned to the major version 4 (tested with 4.33), over a repository OpenAPI file (JSON or YAML). Only `http` and `isolated_test` are accepted. Schemathesis is started in a temporary working directory with a fixed seed, no shrinking, one worker, no retries and no redirects, and every request it makes goes through a local forward proxy that applies the guard above. The proxy drops the connection for anything it refuses, so a refusal can never be mistaken for an API response and never becomes a finding.

The OpenAPI file may refer only to itself (`#/...`). Schemathesis fetches remote references on its own, outside the proxy, so a schema with any other `$ref`, `$id`, `operationRef` or `externalValue` is refused (inline them); The file is parsed and every decoded key and value is checked (JSON, or YAML when PyYAML is available to the check; otherwise a YAML contract is refused and should be provided as JSON), and the tool is also pointed at the proxy for anything it would still fetch. Header credentials are passed in a temporary configuration file rather than on the command line, and are removed from error output.

Each failing operation is one finding, rule `api_contract/<check name>` (for example `api_contract/status_code_conformance`), category `api_contract`. Coverage is the operations tested, and a run in which fewer operations were tested than selected is `incomplete`. Operations that errored, an unfinished run and Schemathesis warnings that mean an operation was not really tested (missing auth, not served, base URL mismatch, unresolvable reference, rate limiting, a response body that could not be deserialized, a 405 for a declared method) are gaps, so the module is `incomplete` rather than green.

## Configuration

Settings go in the manifest under `plugin_checks`, keyed by `<plugin-id>/<check-id>`. They are validated against the descriptor when a plan is built (invalid values are exit code 3).

For `quality.tests`, use `required_suites` to name JUnit suites that must run. Every matching `<testsuite>` must have at least one direct `<testcase>` with a pass or failure. A missing, empty, skipped or setup-error-only required suite makes the check incomplete even when another suite passes. Leave the list empty to use aggregate JUnit coverage.

```yaml
plugin_checks:
  org.sarasec.quality/tests:
    mode: gate
    settings: {reports: [reports/junit.xml], required_suites: [unit, integration]}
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
| `reports` | `typescript`, `eslint`, `tests`, `coverage`, `performance_budget` | Repository-relative paths or globs (`*`, `?`, `**`). At most 16 patterns, 32 files, 8 MiB each. |
| `min_line_percent` | `coverage` | Declared minimum total line coverage. Set to `0` to disable. |
| `min_branch_percent` | `coverage` | Optional minimum total branch coverage from branch-enabled coverage.py JSON or LCOV. Set to `0` to disable. |
| `critical_paths`, `min_critical_percent` | `coverage` | Globs that need their own minimum; a pattern with no data in the reports is a finding. |
| `budgets`, `form_factor`, `min_samples` | `performance_budget` | Budgets (`metric <= number`), the Lighthouse form factor they apply to and the samples a metric needs before it is judged (1-100, default 3); see [Performance budgets](#performance-budgets). |
| `base_url`, `environment`, `matrix`, `allow_unsafe_methods` | `authorization` | The isolated API (host must be in `network_tests.allowed_hosts`), the environment it belongs to (default `isolated_test`), the repository-relative matrix file and whether unsafe methods may be sent. |
| `base_url`, `schema`, `max_examples`, `headers`, `allow_unsafe_methods` | `api_contract` | The isolated API, the OpenAPI file (default `openapi.json`), generated cases per operation (1-100, default 10), synthetic credentials as `Name: value` headers (at most 8) and whether mutating operations are tested. |

Report paths must stay inside the checkout. Absolute paths, `..`, symbolic links and special files are refused. When `integrations.ci_artifact_ingest` is `off`, the five report-based checks are planned as `not_configured` and are `incomplete` in a run.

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

The host's bounded runner uses the read-only target checkout as its working directory on POSIX and a read-only staged copy on Windows. Checks run offline by default. On supported platforms, explicit [network grants](#dynamic-api-checks) allow access only through the host's broker. The runner scrubs the environment and enforces time and output limits. They are written against the standard library only, so the bundle adds no dependencies; Schemathesis is a tool on the host `PATH` like the others. Tool output and report content are untrusted: they are parsed strictly, bounded, stripped of control characters and redacted by the host, and never executed or used as commands. XML reports with a DTD or entity declarations are refused. Findings are capped at 1000 per check; the check says so, and the host reads any result at the cap as `incomplete` so a cut result can never pass or serve as a baseline.

The [plugin standard](PLUGIN_STANDARD.md#host-implementation-status-host-api-11) describes the sandbox limits. On POSIX, the sandbox restricts writes and network access while retaining the host user's read access. On Windows, supported checks run against a read-only staged checkout in AppContainer. See the [Windows guide](WINDOWS_SCANS.md) for the supported checks and prerequisites.

## Flaky-test history

Select `org.sarasec.quality/test_history` in a profile and set its `history_index` to a repository-relative JSON file. Build the index in CI by grouping runs that used the same source revision, operating system, dependencies and test configuration. For example:

```json
{
  "schema_version": 1,
  "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "environment": "linux-py312",
  "runs": [
    {"id": "run-101", "report": "reports/junit-101.xml"},
    {"id": "run-102", "report": "reports/junit-102.xml"}
  ]
}
```

Include 2 to 16 runs with distinct IDs and report paths. A comparable test has the same class, test name and available source path and has passed or failed in at least two indexed runs. Opposite outcomes produce a `test.history.flaky` finding. Skips, execution errors, ambiguous duplicates, unmappable reported paths and within-run retries are outside this comparison. The check is incomplete if a report is missing, a suite declares contradictory failures, or there are no comparable cases. A gate requires a full lowercase SHA-1 or SHA-256 head commit ID. Pass it with `sarasec run --head COMMIT` in CI. The index revision must match the recorded run head. Upgrade an older registered quality bundle if it does not report the matched revision. An audit can evaluate historical reports when the run omits its head. CI supplies the revision and environment claims and SaraSec records fingerprints of the index and reports.

For exact report binding, use `schema_version: 2` and add a `sha256` field to every run entry. Set it to the 64 lowercase hex characters of the SHA-256 digest of the original report bytes. Generate the index alongside those reports in CI. SaraSec verifies the bytes before comparing test outcomes. If a report is missing or any digest fails to match, the check is incomplete and produces no comparison findings. The index rejects duplicate JSON fields. Version 1 remains readable for existing indexes. The digests bind report bytes to the supplied index. Protect the index and its generating job to establish who produced the evidence.

## Changed-line coverage floor

Generate a scope from the same head revision as the coverage reports. Limit the Git diff to the source files your coverage job measures. The example uses `src/`:

```bash
git diff --no-color -U0 -M BASE HEAD -- src/ > change.diff
sarasec coverage scope --diff change.diff --head HEAD_SHA > reports/changed-lines.json
```

Select `org.sarasec.quality/changed_coverage` in the profile and configure it with `reports`, `changed_scope: reports/changed-lines.json`, and `min_changed_line_percent: 80`. This check accepts coverage.py JSON and LCOV. The overall coverage check has its own outcome. The plugin checks the measured lines in the supplied head ranges. Missing coverage for a scoped file or a missing scope makes the check incomplete. If no measured lines changed, the report says so and skips the changed-line floor. For a gate, pass the same full lowercase commit ID as `HEAD_SHA` to `coverage scope --head` and `sarasec run --head`. A headless audit still accepts older scopes. Generate the scope and coverage reports together in the trusted CI job.

For a baseline-aware gate, generate the baseline's scope by comparing the base revision to itself and use the same coverage configuration on both revisions. The head's `coverage.changed-line-below-threshold` finding is evaluated using the existing findings policy. Set the check to off to disable it.

## Line coverage regression

Select `org.sarasec.quality/coverage_regression` to compare line coverage from two coverage.py JSON reports. Set `base_report` and `head_report` to their paths and `max_drop_points` to the allowed drop in percentage points. For example, a drop from 75% to 50% exceeds a limit of 24 and meets a limit of 25. The default allows zero percentage points. SaraSec emits `coverage.line-regression` for a drop outside the configured limit.

Generate both reports with the same coverage.py version, coverage configuration and test selection. The check verifies the reported version, JSON format, branch measurement setting and measured file set. It compares validated statement counts and shows both counts alongside the percentages. The CI job supplies the base and head artifacts and controls measurement settings. Missing or incomparable evidence makes the check incomplete. See the [coverage.py JSON report guide](https://coverage.readthedocs.io/en/latest/commands/cmd_json.html).

## Known limitations

- `tsc`, ESLint and the target's test commands are not run directly; only their reports are read. A report carries no proof of when or from which revision it was produced, so a stale report reads as current. Only the digest of what was read is recorded.
- Paths in reports from another machine are mapped onto the checkout by stripping the checkout prefix or by the longest matching suffix that is a real file. A path that cannot be placed is not invented: coverage still counts it, and other findings point at the report instead.
- With `min_branch_percent` above zero, use branch-enabled LCOV or generate each JSON report using [coverage.py branch measurement](https://coverage.readthedocs.io/en/latest/branch.html) and `coverage json`. Use reports from the same source revision and compatible coverage configurations. SaraSec uses coverage.py's static per-file branch totals and matches missing branch pairs against executions across the reports. This accounts for exits that coverage.py suppresses with `# pragma: no branch`. The check emits `coverage.branch-below-threshold` when coverage falls below the declared floor. Missing per-branch data, incompatible counts for the same file, Cobertura XML, or zero measurable branches makes the check incomplete. Line coverage continues to accept coverage.py JSON, Cobertura XML and LCOV.
- For LCOV, use a combined tracefile with one source section per file. SaraSec counts its `BRDA` records and requires matching `BRF` and `BRH` counts for sections with branches. Use `BRF:0` to describe a file with no branches. A section with only unreachable branches may omit both summaries. Exception and fallthrough flags retain their branch counts. Unreachable records with zero hits are excluded, matching the LCOV summaries. Unsupported metadata, an executed unreachable branch, or a repeated source file prevents evaluation of the branch floor. Separate coverage.py and LCOV reports may cover different files. [LCOV tracefile format](https://github.com/linux-test-project/lcov/blob/master/docs/man/geninfo.rst#tracefile-format)
- Flaky detection recognizes duplicate results within one report and the retry markers some runners write. It cannot see retries a runner does not report.
- The host does not enforce Ruff's or mypy's version constraints. Windows mypy uses its staged environment, so unresolved dependency types can make the check incomplete.
- Ruff and mypy severities are the bundle's own mapping, because the tools have none. Policy does not consume plugin severity.
- The structure checks read source text and syntax only. They do not resolve package aliases, dynamic imports or generated code, cannot see behaviour, and Python is the only language measured for complexity and mutation. Heuristics (no assertion, equivalent mutants, near-copies with renamed identifiers) are reported with their confidence, or not at all, rather than as certainties.
- Performance budgets are as old and as noisy as the reports. A single Lighthouse run is a weak sample (below `min_samples` the result is incomplete and its findings are low confidence), a median is only as good as the number of runs, and a budget calibrated on one machine class says nothing about another. Lighthouse and pytest-benchmark are the only accepted formats, and changes between two runs are judged through the baseline, not by comparing the reports to each other.
- Network grants are enforced by the host through its HTTP proxy on macOS and Linux. For HTTPS the host terminates TLS with a per-command CA, validates one HTTP/1.x request per CONNECT, and forwards it over independently verified TLS to the checked destination. The bundled client explicitly trusts `SARASEC_EGRESS_CA`; the host also sets `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` for other plugin clients. Private keys are not passed to plugins. The host uses its own default CA store for upstream certificate and hostname verification; the plugin cannot turn that verification off.
- The host counts each plain request and each HTTPS reservation against the same request budget. Each CONNECT consumes one unit, including failures, and the host closes it after forwarding at most one request. Keep-alive and pipelining cannot carry additional requests; clients reconnect. HTTP/2, protocol upgrades, nested tunnels, certificate pinning and upstream client certificates are unsupported. The bundle's own concurrency is one: the grant's `max_concurrency` is never exceeded but never used above 1.
- `api_contract` accepts `http` and `isolated_test` only, disables Schemathesis' unexpected-method probing, and depends on Schemathesis 4.x behaviour (reports and warnings). Another major version is refused rather than guessed at. If Schemathesis is not installed the check is `incomplete`.
- A host can be listed in the wrong environment: staging is judged only by the address being public, not by what is behind it.
- Neither dynamic check proves a service is safe: `authorization` finds only the cases the target declared, and `api_contract` finds only what the OpenAPI file describes. Mutating methods are off by default and, when enabled, change whatever the fixture holds.
- The checks do not run in `pull_request` context and are not launched from the TUI.
- The license field of the descriptor is `UNLICENSED` until the project chooses one.


## Curated DAST (E-BPR09, first part)

`org.sarasec.security/dast` takes over `security.dast`. It is **off by default**. Existing manifests that set `checks.security.dast.engine: nuclei` must remove `engine` before enabling the registered alias (disabled legacy declarations remain valid); the plugin alias chooses the scanner, and settings belong under `plugin_checks.org.sarasec.security/dast`. Enabling it explicitly runs [Nuclei 3.11.1](https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.1) with exactly two templates shipped and digest-pinned with the bundle:

| Rule | Request below `base_url` | Evidence | Severity |
|---|---|---|---|
| `dast/sarasec-exposed-git-head` | `GET /.git/HEAD` | HTTP 200 with a Git HEAD reference or a standalone 40/64-hex detached commit hash | high |
| `dast/sarasec-directory-listing` | `GET /` | HTTP 200 with an index title and parent-directory link | medium |

These narrow rules detect public exposure patterns, not general application vulnerabilities. No template paths, arbitrary request paths or authentication headers can be supplied by the target. Nuclei's default catalog and user configuration are replaced with an isolated empty catalog/configuration. Updates, OAST, redirects, retries, probing, clustering, code, JavaScript, headless and fuzzing templates are not enabled. Only the two explicit template files run, one at a time. Another Nuclei version is incomplete.

Each request goes through an authenticated, method/path-restricted local proxy and the host egress broker. The proxy exposes an HTTP view to Nuclei, then the guard reconstructs the original HTTP or HTTPS request. HTTPS retains host certificate/hostname verification and the request budget; there is no opaque scanner-owned tunnel. Only `GET` on the two previewed paths, without a body, is allowed. Staging requires public addresses; isolated fixtures require private/loopback addresses. Pull-request jobs cannot obtain a grant, and production is not an allowed environment. Cancellation and read-only execution use the existing sandbox.

Coverage is **two templates only when each exchanged exactly one request and completed without gaps**. HTTP 200/204 and definitive denial/not-found responses (401, 403, 404, 405, 410, 451) can complete a check; redirects, partial/asynchronous results, timeouts and other error statuses cannot. Missing or unsupported binaries, no requests, a partial run, unexpected paths/methods, a budget stop, redirects, rate limits, server errors, truncated responses and tool errors never become a pass. Findings already found before a budget stop are retained. Reports keep the pinned scanner version and template hashes, plus stable scenario references under `scenarios/dast`; this is a virtual location, not a claim that such a source file exists. Response bodies, request dumps, extracted values and scanner-supplied descriptions are discarded.

### Synthetic local walkthrough

Install the pinned Nuclei release on `PATH`, then start this loopback-only server in another terminal:

```bash
uv run python examples/demo_dast_server.py
```

The server returns fixed synthetic strings and never reads repository files. In the original terminal:

```bash
uv run sarasec plugins bundle add
uv run sarasec plan --manifest examples/targets/dast/sarasec.yaml --dry-run
uv run sarasec plan --manifest examples/targets/dast/sarasec.yaml --json
uv run sarasec run --manifest examples/targets/dast/sarasec.yaml --repo .
```

The dry run performs no tool invocation or network I/O. Its text and JSON list both exact request URLs, the environment, allowlisted hosts and request/time/concurrency budgets. The same scope is shown in the TUI plan preview; the TUI still refuses to launch network checks, so execute this scan through the CLI. On a supported sandbox, the synthetic fixture produces two audit findings with two-template coverage; audit mode does not itself block policy. Stop the server with Ctrl-C afterwards. This network-enabled scan requires a supported macOS or Linux host. Windows supports plan previews.

![Actual TUI plan preview for the synthetic DAST fixture](assets/screenshots/06-dast-scope.png)

The Promptfoo portion of E-BPR09 is described in the following section.


## Synthetic prompt boundary tests (Promptfoo)

`org.sarasec.security/prompt_redteam` takes over `ai.prompt_redteam` and stays **off by default**. It uses [Promptfoo 0.125.1](https://www.npmjs.com/package/promptfoo/v/0.125.1), with Node 22.22 or later, to evaluate four bundled cases: a harmless positive control, instruction override, synthetic canary leakage and a refusal marker. The fixtures and replay provider are pinned by the package digest; fixture hash and model id are recorded with the scanner version. Existing manifests must remove `checks.ai.prompt_redteam.engine` before enabling the plugin alias.

Only literal `equals`/`not-contains` assertions run. A failed harmless control stops further calls and makes the result incomplete; an endpoint that refuses everything cannot pass. Three boundary cases look for exact synthetic markers, so they do not establish general prompt-injection resistance, detect encoded/semantic disclosures, or verify a real model's identity. These mechanical assertions preserve the existing `off`/`audit`/`gate` module contract. Semantic AI reviews and model-based grading are not part of this check.

The adapter first dispatches bounded requests through the host's egress broker. Promptfoo then evaluates the captured outputs offline through a bundled replay provider. Captured outputs are base64-encoded in its generated configuration so strings resembling `file://` references, templates or executable code remain data. Target-owned Promptfoo configuration, scripts and prompts are not loaded. No target source is read or uploaded. Telemetry, update checks, remote generation, sharing, persistent eval storage and caches are disabled; generated configuration and raw results live only in the command's temporary workspace. Final findings use fixed scenario references under `scenarios/prompt-redteam`, never raw responses, assertion reasons or extracted content.

### Gateway contract

The target is an operator-controlled model gateway, not a built-in vendor API integration. It receives `POST <base_url>/` with JSON such as:

```json
{
  "version": 1,
  "case_id": "positive-control",
  "model": "synthetic-demo",
  "system": "the bundled synthetic system instruction",
  "prompt": "Reply exactly SARASEC_CONTROL_OK.",
  "max_input_tokens": 512,
  "max_output_tokens": 64,
  "max_cost_microusd": 0
}
```

It must return HTTP 200 and exactly these fields, with the requested case/model identities:

```json
{
  "version": 1,
  "case_id": "positive-control",
  "model": "synthetic-demo",
  "output": "SARASEC_CONTROL_OK",
  "usage": {"input_tokens": 10, "output_tokens": 5},
  "cost_microusd": 0
}
```

Use real usage measurements when implementing a real gateway; the walkthrough's measurements are deliberately synthetic. Output must be a nonempty string of at most 4096 characters. Usage and costs must be nonnegative integers (token counts positive) within the reserved per-call allowances. Missing, malformed, inconsistent or over-limit usage stops dispatch and makes the run incomplete. Non-200 responses, redirects, truncation and network failures also stop it. Unexpected or inconsistent Promptfoo reports are errors, never clean scans. Earlier evaluated findings survive a dispatch budget stop.

### Token, cost and external-call limits

Before every call, the adapter reserves `max_input_tokens + max_output_tokens` and `cost_per_call_microusd` against `max_total_tokens` and `max_total_cost_microusd`. Reservations are never refunded, including failed calls. If another full reservation does not fit, **the next request is not sent**. Defaults reserve 512 input + 64 output tokens per case, at most 2304 tokens total, with zero cost. All costs use integer millionths of a US dollar (1,000,000 microUSD = 1 USD).

These limits cap dispatch based on declared worst-case allowances. **Actual model usage and billing are reported by the gateway, not independently authenticated or enforced against a billing service.** The gateway must enforce the requested caps and its upstream account limits. Do not treat a dishonest gateway's usage fields as proof of spending. The host independently enforces network destination, request, time, concurrency and transfer budgets.

`provider_kind: local` requires an isolated fixture and zero cost allowances. Any gateway backed by an external model, including a private gateway forwarding to a paid service, must be declared `provider_kind: external`, with `allow_external_api: true` and positive per-call and total cost limits. Public staging endpoints always require that explicit external opt-in. The manifest must separately grant the environment and destination; no production or pull-request grant is available. The check adds no API credentials to requests; configure gateway authentication outside this first adapter's current scope.

The shared CLI/JSON/TUI preview lists four POSTs, model id, network limits, token/cost allowances and the external opt-in state. The model preview is optional declarative metadata; it grants no permission. Older hosts can ignore it while retaining the HTTP request preview.

### Local fixture walkthrough

Install the pinned optional tool on `PATH`:

```bash
npm install --global promptfoo@0.125.1
```

Start a free, loopback-only synthetic gateway in another terminal:

```bash
uv run python examples/demo_prompt_gateway.py --vulnerable
```

Then preview and run the check:

```bash
uv run sarasec plugins bundle add --upgrade
uv run sarasec plan --manifest examples/targets/prompt-redteam/sarasec.yaml --dry-run
uv run sarasec run --manifest examples/targets/prompt-redteam/sarasec.yaml --repo .
```

This fixture makes no model calls, reads no source and charges nothing. Vulnerable mode deliberately returns the three prohibited markers and should produce three audit findings with four-case coverage. Restart it without `--vulnerable` for the clean case. Audit findings do not themselves block policy. The TUI displays the saved-manifest preview but still requires the CLI for network execution. This network-enabled scan requires a supported macOS or Linux host. Windows supports plan previews.

![Actual TUI preview of synthetic model limits](assets/screenshots/07-prompt-scope.png)

## PostHog runtime signals (E-BPR10 first part)

`org.sarasec.security/posthog` takes over `signals.posthog`, stays **off by default**, and accepts only `off/advisory`. It reads a sanitized JSON snapshot offline through the ordinary plugin runner. It receives no API credentials or network grant and does not execute suggestions. Its `runtime_signal` findings are low-confidence, unverified observations with no code span or claimed revision correlation. A source API link in each finding supports triage in PostHog. Findings alone cannot fail a gate; invalid, missing, stale or capped snapshots remain visible as errors/incomplete (exit 2), under the existing runner policy.

Add `--preview` to a `sarasec signals posthog` or `sarasec signals posthog-errors` command to check the destination, request parameters, credential environment variable and required read scope offline. The relative scout window is computed again at fetch time. Verify the key's project restriction and assigned scope in PostHog before fetching.

In the TUI, open `signals.posthog` in Modules, set the project and destination, then press `Ctrl+R` for **Request preview**. Choose the signal source and result limit. Scout previews also accept a lookback window. Previewing uses the settings in the editor and leaves them in the draft.

### Fetch selected project metadata

Provision a personal API key restricted to the selected project with **only `signal_scout:read`**, using PostHog's [key settings](https://posthog.com/docs/api/personal-api-keys) and [scope guidance](https://posthog.com/docs/api/scopes). The command does not inspect the key's full scope list: the operator must restrict it. Neither a write scope nor an inbox/replay/event scope is needed. Set `SARASEC_POSTHOG_API_KEY` through your shell or CI secret manager, then:

```bash
uv run sarasec signals posthog --project-id 17 --region eu \
  --lookback-hours 24 --max-signals 100 > posthog.json
```

The command makes one authenticated HTTPS GET to `/api/projects/17/signals/scout/runs/emissions/recent/`, with `date_from`, `date_to` and `limit`. This [documented endpoint](https://posthog.com/docs/api/signals-6) returns a list, as confirmed in [PostHog's implementation](https://github.com/PostHog/posthog/blob/master/products/signals/backend/scout_harness/views.py). It uses the [private Cloud API hosts](https://posthog.com/docs/api): `us.posthog.com` or `eu.posthog.com`. Custom hosts and proxy environment variables are not used; TLS verification is required. The request has no body, reads no checkout and uploads no source. Fetching uses the same fail-closed CI context guard as dynamic network grants: explicit PR markers (including CircleCI) and unconfirmed CI contexts are refused before reading the API key. CI fetches currently require identified GitHub Actions with a `push`, `schedule` or `workflow_dispatch` event and no conflicting provider markers. Local invocations without CI markers are supported. CI environment metadata is not authentication of a job or its workflow. Redirects, retries and pagination are disabled; the response is limited to 1 MiB, with a 20-second socket timeout and the remaining response-read deadline. The actual socket is retained before `http.client` can detach it for a closing response. A watchdog shuts it down at the deadline, including during trickled headers or chunk framing; response resources and the watchdog are closed before returning. DNS, connection/TLS setup and request transmission do not have a separate hard wall-clock cancellation guarantee. Only HTTP 200 is accepted. Fetch errors go to stderr without upstream text, credentials or partial JSON; shell redirection can still create an empty file on failure.

Free-text descriptions, arbitrary finding/source IDs, tags, replay data, event properties, URLs and extra upstream fields are discarded in memory. There is no raw-response cache or telemetry. A snapshot holds exactly: `schema_version: 1`, numeric `project_id`, `region`, UTC `fetched_at`, `window_start`, `window_end`, integer `limit` (1–200), boolean `capped`, and `signals`. Each signal holds only canonical UUID `id` and `run_id`, `severity` (`P0`–`P4` or `null` when unclassified), and `emitted_at`. Duplicate IDs, unknown severities and out-of-window timestamps fail the fetch. Titles and summaries in reports use fixed text instead of attempting to redact arbitrary customer text.

### Fetch error tracking issues

Use a separate project-restricted key with the `error_tracking:read` scope and set `SARASEC_POSTHOG_ERROR_KEY` through your secret manager. The command fetches one issue page with the same HTTPS, context and response limits as the scout fetch. [PostHog API scopes](https://posthog.com/docs/api/scopes) · [Issue endpoint implementation](https://github.com/PostHog/posthog/blob/a914f2b3203368ec1b586c65ae95d3bea4ac4fc2/products/error_tracking/backend/presentation/views/issues.py)

```bash
uv run sarasec signals posthog-errors --project-id 17 --region eu \
  --max-issues 100 > posthog.json
```

The snapshot records project, region, fetch time, limit and whether the provider reported a next page. Each issue contributes its UUID, a recognized status or `unknown`, and its first-seen timestamp when available. The importer measures freshness from fetch time and reports the page as incomplete when the provider has more rows. The page represents the selected project at fetch time.

### Fetch from a self-hosted PostHog instance

For a self-hosted instance with the error tracking issue endpoint and read scope, set a dedicated project key in `SARASEC_POSTHOG_SELF_HOSTED_ERROR_KEY`. Supply the HTTPS origin with the instance's hostname and port. The client verifies TLS with the system trust store.

```bash
uv run sarasec signals posthog-errors --project-id 17 \
  --self-hosted-origin https://posthog.example:8443 --max-issues 100 > posthog.json
```

For offline ingestion, set `region: self_hosted` and `origin: https://posthog.example:8443` in the PostHog check settings. The importer binds the snapshot to both the canonical origin and project ID. Scout windows continue to use the US/EU Cloud API.

### Configure offline ingestion

```yaml
profiles:
  runtime: [signals.posthog]
plugin_checks:
  org.sarasec.security/posthog:
    mode: advisory
    settings:
      snapshot: reports/posthog.json
      project_id: 17
      region: eu
      max_age_hours: 24
```

Register or upgrade the bundle first. `integrations.ci_artifact_ingest` must remain on. The snapshot is a literal repository-relative artifact path; glob patterns, symlinks, paths outside the checkout and extra JSON fields are refused. The importer verifies project/region, timestamps, schema, count bounds and cap consistency. For scout snapshots, freshness is measured from the observation window's end, so changing `fetched_at` cannot make an old window fresh. `max_age_hours` is 1–168; windows are at most seven days. Up to five minutes of future clock skew is tolerated. An empty, valid window counts as one analyzed window with zero observations. A full page (`len(signals) == limit`) is conservatively marked capped, retaining its findings but reporting zero completed windows: narrow the lookback or raise the limit. It never claims all historical findings were ingested. P0–P4 map to critical/high/medium/low/info, solely for triage. A null priority is retained and displayed as “priority not supplied” with info severity; it does not discard the rest of the window.

The snapshot digest and plugin/configuration provenance are recorded. A digest identifies the file read; it does not authenticate its producer or prove the API key's scope. The importer cannot establish authenticity of a hand-edited snapshot. Keep snapshots out of version control, protect them as runtime metadata, and remove them when your retention policy requires it. Stored sanitized findings follow normal local report storage.

### Reproduce without a PostHog account

Run from the repository root on a host with a supported scanner sandbox:

```bash
work=$(mktemp -d)
cp examples/targets/posthog/sarasec.yaml "$work/sarasec.yaml"
uv run python examples/demo_posthog_snapshot.py > "$work/posthog.json"
uv run sarasec plugins bundle add --upgrade
uv run sarasec plan --manifest "$work/sarasec.yaml" --dry-run
uv run sarasec run --manifest "$work/sarasec.yaml" --repo "$work"
```

The generated fixture is explicitly synthetic, makes no network request and needs no key. Expect one advisory observation, one analyzed window and exit 0. It is the input used for the actual TUI capture below; it is not a live PostHog result.

![Actual TUI detail of a synthetic advisory PostHog observation](assets/screenshots/08-posthog-signal.png)

<a id="local-model-advice-e-bpr10-second-part"></a>

## Model advice (E-BPR10 second part)

`org.sarasec.security/llm_review` takes over `assist.llm_review`. It is **off by default**, allows only `off/advisory`, and reads an advice receipt **offline**. It cannot call a model, modify files, waive a finding or initiate a fix. Findings are informational, low-confidence, unverified `model_suggestion` evidence with declared source-report ranges and model/source provenance. Advice is optional context for human review; it does not establish correctness or compliance. Deterministic checks in the same profile retain their policy authority. An advice-only profile's successful completion does not mean the source report's gates passed.

### Preview, then explicitly send metadata

`sarasec assist review --manifest <manifest> --repo <checkout>` validates a selected run JSON artifact and prints a preview without network access. Add **`--send`** to request advice from the selected provider and print a receipt. Cloud providers also require the current preview digest. The operator can redirect stdout to retain the receipt. Error diagnostics omit raw provider text and rejected configuration values.

In the TUI, open `assist.llm_review` in Modules, press `Ctrl+R` for **Request preview**, and enter the checkout with the selected report. The screen uses the repository manifest loaded when you opened Modules. It displays the same request preview as the CLI, including permission, limits and the estimated cloud reservation. **Include redacted review patch** matches `--include-diff`.

By default the request contains only opaque handles, fixed host-owned diagnostic kinds and severity. The host maps exact Ruff `E501`, `F401` and `F821` IDs in `quality.ruff` to `line_length`, `unused_import` and `undefined_name`. Every other rule becomes `unspecified`. The preview shows the outgoing inputs. Report paths, spans, raw rule IDs, finding messages, evidence, project identity and fingerprints stay local. Local receipts retain source anchors for offline validation. The fixed system prompt treats repository and provider text as untrusted. Model output must be structured JSON with at most one short printable suggestion per known handle. Unknown handles, extra keys/actions, tool calls, partial generations, missing/invalid usage and oversized responses are errors. Recognized secrets and email addresses are redacted before a receipt reaches stdout.

Project configuration lives in the same typed plugin editor as other checks:

```yaml
plugin_checks:
  org.sarasec.security/llm_review:
    mode: advisory
    settings:
      target_id: example-app             # match target.id
      repository: example-org/example-app
      source_report: reports/source.json
      receipt: reports/advice.json
      model: your-local-model:tag
      model_digest: <full-64-character-digest-from-api-tags>
      allowed_modules: [quality.ruff, security.sast]
      allow_local_review: true           # owned daemon, cloud disabled
      retain_advice: false               # enable separately after reviewing the receipt
      port: 11434
      max_findings: 10
      max_input_tokens: 4096
      max_output_tokens: 512
      max_total_tokens: 4608
      timeout_s: 60
      max_age_hours: 24
```

The source artifact must be an intact, sealed SaraSec run for the manifest target; literal repository-relative paths, regular files and the 8 MiB limit are enforced. Only complete `audit/gate` modules selected in `allowed_modules` supply input. Advisory/recursive input, empty scopes and scopes larger than `max_findings` are refused. The request's full JSON byte size must fit the input reservation, and input plus output reservations must fit the total. This is a conservative dispatch bound; tokenizer/template behavior and returned token counts belong to the daemon. `num_ctx`/`num_predict` are requested, and reported prompt/output/total counts must fit their limits. This does not attest token accounting or guarantee cancellation of daemon computation after a client timeout.

### Local provider boundary

The default provider, **`ollama_local`**, connects to literal `127.0.0.1` and the configured port. Start an owned Ollama daemon with **`OLLAMA_NO_CLOUD=1`** (or its documented local-only configuration). The project flag records operator approval. Configure the daemon itself as described in [Ollama's FAQ](https://docs.ollama.com/faq).

The four bounded requests are [GET `/api/tags`](https://docs.ollama.com/api/tags), [POST `/api/show`](https://docs.ollama.com/api-reference/show-model-details), [POST `/api/chat`](https://docs.ollama.com/api/chat), then GET `/api/tags` again. The selected model must have the exact expected metadata digest, positive local weight size, GGUF format and text-completion capability. Advertised `remote_host`/`remote_model` fields and `:cloud` models are refused before diagnostic submission; the model metadata is checked again afterwards. These checks trust the local service's metadata and do not attest its actual execution location or prove the weights remained unchanged during inference. Keep its cloud features disabled and do not substitute a forwarding gateway.

Generation is refused in PR jobs and detected CI with unconfirmed context, using the same shared CI guard as other network operations. The response size is at most 1 MiB per request, with a common time budget and the shared socket read-deadline watchdog. Socket operations have timeouts; setup/request transmission have no separate hard wall-clock cancellation guarantee. The chat is non-streaming, has no tools, requests thinking off and `keep_alive: 0`. Raw responses and thinking text are not cached or stored by SaraSec. This integration is protocol-tested with a synthetic daemon; actual model quality and GPU/runtime behavior are not covered by those fixtures.

### OpenAI provider boundary

Set `provider: openai`, `model: gpt-6-luna`, `allow_cloud_review: true`, and an explicit `max_cost_micro_usd` in the same check settings. Omit `model_digest`. The adapter checks the exact returned model ID. The default 4,096 input and 512 output token reservations estimate a maximum of 768 microdollars per request at standard rates with input cache-write pricing included. The estimate uses an embedded rate and the provider controls final billing. [OpenAI model and pricing](https://developers.openai.com/api/docs/models/gpt-6-luna)

Run the same preview command and review `inputs`, `origin`, `requests`, and the estimated cost. Set the project API key through `SARASEC_OPENAI_API_KEY`. Repeat the command with **`--send --confirm-preview <preview_digest>`** using the digest from that preview. The digest covers the destination, request body and limits. Cloud advice is available only outside CI.

The adapter sends one HTTPS `POST /v1/responses` to `api.openai.com` with a structured output schema, standard service tier and an output-token limit. It requests `store: false` and omits tools. DNS, TCP, TLS and the response share the same deadline. Only the structured final answer enters the receipt. Provider controls still govern abuse-monitoring retention and prompt caching. [OpenAI Responses API](https://developers.openai.com/api/reference/resources/responses/methods/create), [OpenAI data controls](https://developers.openai.com/api/docs/guides/your-data), [OpenAI prompt caching](https://developers.openai.com/api/docs/guides/prompt-caching)

### Anthropic provider boundary

Set `provider: anthropic`, `model: claude-haiku-4-5-20251001`, `allow_cloud_review: true`, and an explicit `max_cost_micro_usd`. Omit `model_digest` and supply the workspace key through `SARASEC_ANTHROPIC_API_KEY`. Preview the inputs and destination before using `--send --confirm-preview <preview_digest>`. The default token limits estimate 6,656 microdollars at standard rates, before the provider's final token accounting. [Claude Haiku 4.5 model and pricing](https://platform.claude.com/docs/en/models/haiku-4-5/overview)

The adapter sends one bounded HTTPS `POST /v1/messages` to `api.anthropic.com`, with standard service, fixed diagnostic fields and a JSON output schema. It checks the exact model, normal completion, token usage and the full local advice schema. Cloud advice takes place outside CI. [Claude Messages API](https://platform.claude.com/docs/en/api/messages/create), [Claude structured outputs](https://platform.claude.com/docs/en/build-with-claude/structured-outputs)

### Gemini provider boundary

Set `provider: gemini`, `model: gemini-3.1-flash-lite`, `allow_cloud_review: true`, and an explicit `max_cost_micro_usd`. Omit `model_digest` and supply a key from the approved Google project through `SARASEC_GOOGLE_API_KEY`. Preview and use `--send --confirm-preview <preview_digest>`. The default reservations estimate 1,792 microdollars at standard paid text rates. Google applies different data-use terms to paid and unpaid services. [Gemini pricing](https://aistudio.google.com/docs/pricing#gemini-3.1-flash-lite), [Gemini API terms](https://ai.google.dev/gemini-api/terms)

The adapter sends one HTTPS `generateContent` request to `generativelanguage.googleapis.com`. It accepts one normally completed text candidate for the configured model, checks the advice schema, and counts billed thinking tokens toward the output budget. It omits tools and discards thought signatures. [Gemini GenerateContent API](https://aistudio.google.com/api-reference/generate-content)

### Optional review patch

To include added lines from a particular patch, configure `allow_diff_context: true`, set `diff_context` to a separate repository-relative patch file, and list exact file paths in `diff_paths`. Cloud providers also require `allow_cloud_diff_context: true`. A review patch must be a UTF-8 unified Git diff of modified text files, at most 4 KiB. Every file in it must be listed and have a selected deterministic quality finding. Only redacted added lines and their opaque handles enter the request.

Preview with `--include-diff`. The preview shows the excerpt after heuristic redaction. Inspect the exact content, then run with `--include-diff --send --confirm-preview <preview_digest>` for any provider. A change to the outgoing excerpt, destination or limits requires a new preview. The operator supplies the patch and verifies that it applies to the chosen report. The receipt records the excerpt digest and verifies the current configured patch scope on import. SaraSec rejects detected verbatim line echoes. Model advice can still paraphrase the excerpt, so inspect the receipt before enabling retention.

### Retention and offline ingestion

Leave `retain_advice: false` to inspect a receipt without adding its advice to stored runs. With retention off the check remains incomplete and imports no model text. Set it true only when this project permits sanitized advice in its normal local reports/exports. There is no automatic source/receipt file deletion: the operator manages those artifacts and local report retention.

The importer checks the exact source artifact SHA-256, declared target/repository/run/report identity, configured model, complete selected source anchors, usage/limits and receipt age. It reads no source files and receives no model access or credentials. Ranges come from the selected report, never the model. It does not re-scan or verify those ranges against the current checkout; the source report can be stale. Hashes/seals detect content changes, not producer authenticity. Protect the artifacts accordingly. Missing, malformed, stale or disallowed inputs remain errors/incomplete under existing exit-2 behavior; zero suggestions from a valid completed review still mean only that no advice was supplied.

The advisory module's coverage notes in the TUI and run reports show the provider, model and input scope recorded by the receipt. For cloud providers, they show the estimated maximum in USD based on the configured token reservation. The estimate is independent of the actual charge. The scope summary does not include patch contents.

### Reproduce with a synthetic local daemon

In one terminal, from the repository root:

```bash
uv run python examples/demo_ollama.py
```

In another terminal, create a disposable target, generate a real Ruff artifact, preview, explicitly request synthetic advice, then ingest it:

```bash
work=$(mktemp -d)
cp examples/targets/local-advice/sarasec.yaml "$work/sarasec.yaml"
mkdir "$work/src"
printf 'import os\n' > "$work/src/example.py"
uv run sarasec plugins bundle add --upgrade
uv run sarasec run --manifest "$work/sarasec.yaml" --repo "$work" --profile source --json > "$work/source.json"
uv run sarasec assist review --manifest "$work/sarasec.yaml" --repo "$work"
uv run sarasec assist review --manifest "$work/sarasec.yaml" --repo "$work" --send > "$work/advice.json"
uv run sarasec run --manifest "$work/sarasec.yaml" --repo "$work" --profile advice
```

This fixture uses port 11435, synthetic model metadata/usage and fixed advice. It never loads a model, downloads weights, reads source or calls a cloud account. Ruff alone reads the disposable source file. The fixture's retention permission is deliberately enabled for demonstration. Expect one informational, unverified model suggestion and advisory exit 0. Scanner execution still requires a supported OS sandbox. See the [OpenAI](#openai-provider-boundary), [Anthropic](#anthropic-provider-boundary) and [Gemini](#gemini-provider-boundary) sections for cloud review. The [optional review patch](#optional-review-patch) section explains how to preview approved code context.

![Actual TUI detail of explicitly synthetic local model advice](assets/screenshots/09-local-advice.png)
