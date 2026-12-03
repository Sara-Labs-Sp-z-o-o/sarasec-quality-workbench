# SaraSec Quality Workbench — External Backend

**Implementation specification | v1.0 | 2026-11-07**  
**Repository:** `sarasec-quality-workbench` (canonical GitHub repository and Python distribution name)  
**CLI command:** `sarasec` (short operator command; no web UI)  
**Primary purpose:** mostly deterministic verification of AI-assisted and human-authored code, with security and reliability checks in the same pipeline.  
**Interface owner:** [`frontend.md`](frontend.md) (terminal UI, not a web frontend).  
**Target integration:** any repository described by a target manifest (section 3.1).

## 1. Engineering contract

Build a **portfolio-first, production-useful, local-first hybrid** development tool that:

1. Checks a local repository or an isolated CI checkout without needing a persistent server.
2. Runs composable, independent quality/security checks; represents check coverage and failures truthfully.
3. Explains reproducible violations with locations, evidence, rule references, recommended remediation direction and agent-ready acceptance criteria.
4. Compares a PR with a trustworthy target-branch baseline and **blocks new/regressed violations** under an approved deterministic policy.
5. Integrates existing quality/test artifacts rather than requiring a second copy of every target's tooling.
6. Never repairs application source, writes a code patch, submits an AI-generated fix or treats an LLM verdict as proof of security.
7. Works against Python and TypeScript repositories first, while remaining configurable for other and mixed-language repositories.
8. Supports offline/local execution, independent GitHub Actions execution, and later optional remote coordination through the same core contracts.

**Trust boundary:** the workbench is an auditor, not a runtime security proxy. Authentication, consent, ownership, AI budgets, encrypted storage, payment-related controls and realtime termination stay inside the target application.

**Mandatory safety invariants:** source-code read-only; only expressly requested workbench configuration/report files may be written; no unrestricted production network scans; no real user data; no unapproved external source transmission; scanner errors never masquerade as clean results.

## 2. Architecture and package layout

Recommended stack: **Python 3.12+**, `uv` or equivalent pinned environment manager, **Typer** (CLI), **Pydantic** (configuration/contracts), **Textual** (TUI in the companion spec), **SQLite** local state (migrated via a tested schema version), `pytest` and typed interfaces. An optional thin FastAPI coordinator can be deployed when remote use becomes necessary; it must not be needed for local/CI scanning.

Suggested package boundaries (illustrative; names may vary, boundaries must not). Scanner-specific implementations live in plugin packages. The default distribution bundles reviewed first-party plugins; core-only operation must not depend on their binaries or libraries.

```text
sarasec-quality-workbench/
  README.md            # GitHub landing page: clear, truthful, visual, navigable
  pyproject.toml       # distribution name sarasec-quality-workbench; CLI: sarasec
  src/sarasec/
    cli/                # commands, output and exit codes
    core/               # models, planner, runner, cancellation, budgets
    config/             # schema, profiles, versioned policy, validation
    plugins/            # host registry, contracts and lifecycle (planned)
    baseline/           # diff matching, finding identity, waivers
    policy/             # deterministic CI decisions
    findings/           # normalization, evidence, exports, run history
    github/             # portable CI integration, optional feedback
    tui/                # Textual entry point; specified in frontend.md
    api/                # optional thin remote coordinator
  tests/{unit,integration,fixtures,contract,security}/
  plugins/              # separately packaged first-party default-bundle plugins
  examples/targets/
  docs/
    README.md          # documentation navigation
    SCREENSHOTS.md     # reproducible, sanitized capture protocol
    assets/screenshots/ # real images from functioning Textual application
```

Dependency direction: **CLI/TUI/CI/API -> core application services -> host interfaces <- plugin check adapters**. Plugin checks run through the host's bounded runner; outputs never become executable instructions. The host owns state, policy and verdicts. A default bundle uses the same contract, controls and conformance tests as an external package; packaging does not grant permissions. Preserve existing built-in module keys as stable aliases until a reviewed migration maps plugin IDs, config and baseline fingerprints. Core-only installation remains usable with no plugin checks installed and reports missing required checks honestly.

All check adapters, bundled or independently distributed, follow the proposed [plugin standard](../../docs/PLUGIN_STANDARD.md). The standard defines the host contract. Registration (E-BPR02a), bounded execution of plugin checks through the host runner (E-BPR02b, host API 1.1) and the default quality bundle (E-BPR03: Ruff, mypy and report ingestion for TypeScript, ESLint, tests and coverage), the default security bundle (E-BPR04: TruffleHog, OSV-Scanner report ingestion and Semgrep with a pinned rule pack) and the baseline-aware policy, waivers, exit codes and exports (E-BPR05, see [CI and baselines](../../docs/CI_AND_BASELINES.md)) are implemented, and the end-to-end suite that runs the default bundle and an independent plugin through the same host (E-BPR05a, see the [plugin standard](../../docs/PLUGIN_STANDARD.md)) is in place. The source-level quality modules (E-BPR06: complexity, duplication, declared architecture boundaries, test integrity and a bounded selective mutation runner) are implemented as checks of the default quality bundle, see the [default bundle guide](../../docs/DEFAULT_BUNDLE.md#structure-and-test-quality-checks). It extends these shared contracts without creating a separate policy engine or changing core language requirements. Python/TypeScript, scanner, test/coverage, dynamic and advisory integrations are planned as plugins; the core owns generic infrastructure.

## 3. Shared data models and interfaces

### 3.1 Target manifest

Each target defines `id`, repository identifier, languages, component paths, trusted baseline ref, permitted environments, rule packs, check overrides, quality/test artifact locations, runtime test fixture contracts, and optional integrations. A manifest is validated against a **versioned strict schema**; unknown keys, unsafe paths, unsupported modes and invalid combinations fail validation.

Precedence: **versioned defaults -> target profile -> explicit local/manual override**. Local overlays must never silently alter CI policy. CI uses an explicit, versioned manifest and records its digest. Local UI edits its own workbench configuration; exporting a manifest into a target repository requires an explicit operator action and normal code review.

Local overrides are stored per target as versioned revisions in the workbench's SQLite store, outside the target repository. An explicit save validates the resulting configuration against the shared schema and atomically records a new, diffable and hashable revision. Rollback restores a selected prior revision as a new revision, preserving history. CLI and TUI use the same effective-configuration service and precedence rules; the same manifest, profile and local override must produce the same effective configuration and plan. CI continues to use its explicit versioned manifest and does not silently consume local overrides.

Configuration stores **references to secrets** (environment variables, OS secret store, CI secret names), never secret contents. Profile examples must use synthetic placeholders.

### 3.2 Stable execution and findings models

Required run fields: `run_id`, `target_id`, `repository`, `head_sha`, `base_sha`, `context`, `profile`, `policy_digest`, `ruleset_digest`, `scanner_versions`, `started_at`, `finished_at`, `module_status`, `coverage`, `limits_used`, `report_digest`.

Required finding fields: `finding_id`, `fingerprint`, `category`, `rule_id`, `engine`, `engine_version`, `severity`, `confidence`, `path`, `span`, `symbol` (when available), `message`, `evidence_ref`, `remediation_guidance`, `first_seen`, `last_seen`, `baseline_relation`, `verification_status`, `status`, `provenance`.

- Finding identity uses stable rule/path/symbol/context components and change-aware matching; **line number alone is not a fingerprint**.
- Normalize and retain source diagnostic IDs; never promote an AI opinion into deterministic `verified` status.
- Deduplicate repeated scanner reports while retaining raw scanner provenance and separate detector evidence.
- Data minimization: prefer file/line/rule IDs and short scrubbed excerpts; redact tokens, names, email addresses, prompts, response bodies and arbitrary sensitive text.
- Record analyzed files/manifests/endpoints; `zero findings` with `zero coverage` is **not** `passed`.

Module terminal states: `passed`, `findings`, `error`, `skipped`, `disabled`, `not_applicable`, `incomplete`, `cancelled`. A run may be `passed`, `policy_failed`, `incomplete`, `failed_to_start` or `cancelled`. An incomplete required gate never yields a green CI result.

### 3.3 Module and mode contract

Every *check/integration module* is independently visible and configurable in the TUI and CLI, including modules not available in the current target language. Modes for deterministic checks: `off`, `audit`, `gate`. AI and imported analytics signals: `off` or `advisory` only. Optional integration switches (CI-artifact ingestion and GitHub feedback) use `on` or `off`, without independently altering the gate policy. Supported contexts: `local`, `pull_request`, `scheduled`, `manual`; network-active modules require explicit environmental permission and tighter limits.

```yaml
schema_version: 1
target:
  id: demo-app
  repository: example-org/demo-app
  languages: [python, typescript]
  components:
    backend: apps/api
    frontend: apps/web
execution:
  default_profile: standard
  network: denied
  max_parallel_checks: 3
profiles:
  fast: [quality.ruff, quality.mypy, quality.typescript, security.secrets]
  standard: [quality.ruff, quality.mypy, quality.typescript, quality.eslint,
             quality.tests, quality.coverage, quality.architecture,
             quality.test_integrity, security.secrets, security.dependencies,
             security.sast]
  deep: [quality.complexity, quality.duplication, quality.mutation_smoke,
         security.containers_iac, security.api_contract,
         security.authorization, security.dast, ai.prompt_redteam,
         assist.llm_review, signals.posthog]
checks:
  security:
    secrets: {mode: audit, engine: trufflehog}
    dependencies: {mode: audit, engine: osv-scanner}
    sast: {mode: audit, engine: semgrep}
    containers_iac: {mode: "off", engine: trivy}
    api_contract: {mode: "off", engine: schemathesis}
    authorization: {mode: "off"}
    dast: {mode: "off", engine: nuclei}
  quality:
    ruff: {mode: audit}
    mypy: {mode: audit}
    typescript: {mode: audit}
    eslint: {mode: audit}
    tests: {mode: audit, source: ci_artifacts}
    coverage: {mode: audit, source: ci_artifacts}
    architecture: {mode: audit}
    test_integrity: {mode: audit}
    complexity: {mode: "off"}
    duplication: {mode: "off"}
    mutation_smoke: {mode: "off"}
    performance_budget: {mode: "off"}
  ai:
    prompt_redteam: {mode: "off", engine: promptfoo}
  assist:
    llm_review: {mode: "off", provider: local}
  signals:
    posthog: {mode: "off"}
integrations:
  ci_artifact_ingest: {mode: "on"}
  github_feedback: {mode: "off"}
policy:
  strategy: baseline_aware
  critical_legacy_policy: explicit_approval_required
network_tests:
  allowed_environments: [isolated_test, staging]
  allowed_hosts: []
  max_requests: 100
  max_duration_seconds: 120
  max_concurrency: 2
```

This is a **contract example**, not an instruction to enable every module immediately. All resource caps and precise thresholds are validated per target; values above are starter examples for synthetic tests. The TUI must expose every module and its current effective configuration, including inherited settings.

## 4. Deterministic quality engine

| Key | Check / adapter | Required behavior and evidence |
|---|---|---|
| `quality.ruff` | Python lint | Run or ingest the target's existing Ruff configuration, retain exact rule IDs and tool version, respect target paths; no duplicate lint installation in the target. |
| `quality.mypy` | Python typing | Use existing strict mypy when applicable; show analyzed module count, exclusions and config hash. |
| `quality.typescript` | TypeScript typing | Use target `tsc --noEmit`; correctly distinguish this from ESLint. |
| `quality.eslint` | JS/TS lint | Run/ingest actual ESLint only where configured; report `not_configured` rather than pretending `tsc` is lint. |
| `quality.tests` | Test outcomes | Ingest pytest/Vitest/Playwright and declared runner artifacts; distinguish fail, no discovered tests, skipped-only, flaky/retried and execution error. |
| `quality.coverage` | Coverage | Ingest coverage.py/LCOV; compare changed lines and selected critical paths with declared threshold; report missing/incomparable coverage. Coverage alone never certifies meaningful tests. |
| `quality.architecture` | Module boundaries | Target-specific declared import boundaries, forbidden dependency directions, import cycles and package layering; no invented universal architectural rules. |
| `quality.test_integrity` | Test credibility | Deterministic checks for test discovery, selected all-skipped suites, xfail/no-assert anti-patterns where statically recognizable, suspicious coverage drops and test suppression. Emit confidence; don't assert all tests are fake from heuristics. |
| `quality.complexity` | Maintainability | Use language-appropriate analyzer / existing Ruff or ESLint metrics, track per-module baseline and meaningful regressions. |
| `quality.duplication` | Duplicated code | Optional conservative duplicate detector, configurable minimum block size and exclusions; baseline-aware, not a blanket blocker for generated code. |
| `quality.mutation_smoke` | Test effectiveness | Selective mutation tests on high-risk deterministic modules in a sandbox; bounded runtime, manual/scheduled by default. |
| `quality.performance_budget` | Regressions | Compare provided CI/Lighthouse or deterministic benchmark artifacts using target-defined budgets, environments and statistical interpretation; no misleading cross-machine comparisons. |

For **AI-assisted development**, add declarative heuristics for new unpinned/invented dependencies, unused imports/exports, suspicious test-only conditionals, duplicate implementations of the same responsibility, broad exception swallowing, missing async resource cleanup and deprecated API calls **where supported by a deterministic rule**. Label semantic concerns `review_required` if they cannot be mechanically proven.

When executing a target's own tests or compiler commands, treat them as arbitrary code: run only preapproved commands in an isolated unprivileged local/CI environment; never execute fork PR scripts on a privileged coordinator. Existing CI artifact ingestion is preferred when practical.

## 5. Security engine

| Key | Preferred implementation | Acceptance criteria |
|---|---|---|
| `security.secrets` | TruffleHog, reused from the target's existing pre-commit configuration | Controlled CLI/CI invocation; synthetic leaked tokens detected; **actual secret values never saved** in reports; skipped hook is not a successful scan. |
| `security.dependencies` | OSV-Scanner | Parse pinned Python/JS lockfiles (including `uv.lock` if present), record manifests and versions scanned, map vulnerability/fix references; zero analyzed dependencies => incomplete. |
| `security.sast` | Semgrep | Pinned rule pack plus narrow target-specific rules for injection, unsafe subprocess, auth/ownership indicators, secret logging; confidence calibrated using synthetic positives and negatives. |
| `security.containers_iac` | Trivy | Explicit Docker/container and applicable infrastructure configuration checks; never claim Terraform coverage if target has no Terraform. |
| `security.api_contract` | Schemathesis adapter | Validate declared OpenAPI contract against **isolated synthetic** API; bounded request methods and fixture cleanup; no real data. |
| `security.authorization` | Custom declarative scenario runner | Two-user/admin/anonymous personas, owner and token-boundary tests; expected permissions come from target-owned matrix, not inference. |
| `security.dast` | Nuclei low-impact, curated templates | Allowlisted staging/isolated hosts only; dangerous and destructive templates excluded; dry-run displays requests, scope and budget. |
| `ai.prompt_redteam` | Promptfoo test adapter | Synthetic prompt-injection, data leakage and refusal/guardrail tests with pinned fixtures, model-cost/token budgets, explicit opt-in for any external API. |

Use one primary dependency scanner and one primary SAST engine. Containers and IaC have a separate purpose; engine duplication is not the goal. Scanner versions and ruleset hashes must be pinned and included in reproducible reports. Check compatibility with actual lockfiles and GitHub features as part of adapter contract tests.

**Dynamic test safety:** permitted domain list, DNS/IP validation and revalidation (including redirects), deny private/control-plane destinations unless an isolated local fixture is deliberately declared, explicit staging environment, per-operation quotas, concurrency caps, request/body limits, circuit breaker, cancellation, cleanup, synthetic identities, and audit trail. Dynamic tests must refuse production profiles and unknown hosts before sending the first request.

## 6. Baseline-aware policy and CI behavior

Implement stable PR comparison against the actual target branch, not yesterday's dashboard state:

1. Scan or ingest compatible artifacts for `base_sha` and `head_sha` using equivalent scanner, ruleset, config and scope; prove the base ref is genuine and protected.
2. Match findings via stable fingerprints and rename/symbol mapping; classify `new`, `regressed`, `existing`, `resolved`, `unclassified`.
3. For coverage/tool mismatch, report **`unclassified` / `incomplete`**, not automatically `new` or `clean`.
4. Evaluate only enabled, approved, **deterministic** gate rules. Newly introduced/regressed findings above per-module severity/confidence thresholds can block. A separately approved critical-risk rule may also block pre-existing critical exposure; record its owner and justification.
5. Show existing debt in a separate backlog with accountable suppressions (scope, reason, approver, expiry), no silent permanent broad ignore rules.
6. Publish a machine-readable verdict and human-readable explanation: violations, files, evidence, exact check versions, baseline/new distinction, unavailable checks and suggested verification commands.
7. The same source revisions, configuration, artifacts, and policy evaluation date yield the same deterministic verdict. Nondeterministic model advice cannot alter it.

**Exit codes:** `0` = complete checks and policy passed (audit findings permitted); `1` = policy blocked; `2` = required checks incomplete or unavailable; `3` = invalid configuration/execution setup; `130` = user cancelled. A required CI gate must not consider `2` successful. In audit mode failures are still visible and may be nonblocking only under an explicitly documented policy.

**Integration switches:** `integrations.ci_artifact_ingest` controls imported test/coverage/CI status artifacts; when disabled and no directly executed alternative exists, relevant quality modules report `not_configured`/`incomplete` rather than passing. `integrations.github_feedback` controls publication of GitHub summary/check metadata; CI exit codes and local reports remain authoritative even when publishing is off.

**Profiles:** `fast` for local pre-commit checks, `standard` for PRs, `deep` for scheduled/manual controlled testing. Each profile respects independently selected modules; opting into `deep` does not silently enable a network-active module.

## 7. Advisory intelligence and runtime signals

### 7.1 Provider-agnostic AI review — `assist.llm_review`

Provide a provider interface for **Ollama/local models by default**, with opt-in OpenAI, Anthropic, Google and extensible providers. Each project specifies permitted providers, model IDs, token/cost ceilings, file/diff scope, redaction, retention policy, network allowlist and timeout. External source transmission is **off** unless affirmatively authorized. Use deterministic findings and small diffs as context; treat repository content as untrusted instructions.

Return **advice only**, with an explicit evidence type (`heuristic`, `model_suggestion`, `linked_deterministic_finding`), source ranges and confidence limitations. LLMs cannot independently create a blocking verdict, suppress a deterministic issue, assert compliance, modify files or trigger a fix. Support operator review and optional export of an agent-ready explanation.

### 7.2 PostHog Self-Driving / error signals — `signals.posthog`

Implement a **read-only** optional adapter for the selected PostHog project. Prefer documented report/finding metadata and minimal `signal_scout:read` / appropriate read scopes; verify currently supported endpoints before coding. Import issue ID, title, severity/impact if available, timestamps, affected revision or release (if provided), sanitized evidence summary and source URL. Avoid session replay payloads, user-authored text, raw user identifiers and detailed event properties.

PostHog signals are **runtime observations**, not static code violations; correlate to a known commit or deterministic finding only with actual evidence. Display as advisory `runtime_signal`, retain provenance and allow triage, but never block CI solely from a PostHog agent recommendation. This platform never authorizes PostHog to open PRs or trigger autonomous fixes.

References: [PostHog Self-Driving](https://posthog.com/docs/self-driving), [Signals API](https://posthog.com/docs/api/signals-6), [PostHog API scopes](https://posthog.com/docs/api/scopes).

**Implemented first part of E-BPR10:** explicit `sarasec signals posthog` acquisition from the documented recent scout-emissions endpoint, using `signal_scout:read`, followed by offline advisory snapshot ingestion through `org.sarasec.security/posthog`. Only emission/run UUIDs, priority, timestamps and selected project/region survive the fetch. Free-text titles/descriptions are replaced with a fixed title and evidence summary; source URLs are constructed from validated metadata. Snapshots have project/region binding, freshness checks, a visible row cap and no asserted revision correlation. See the [walkthrough and limits](../../docs/DEFAULT_BUNDLE.md#posthog-runtime-signals-e-bpr10-first-part).

**Implemented second part:** `sarasec assist review` previews fixed diagnostic kinds, severity and opaque handles. It requires `--send` and project permission. Local Ollama is the default and requires the expected model digest. OpenAI, Anthropic and Gemini require an exact configured model ID, an explicit cost estimate ceiling and the current preview digest. All providers use bounded scope, token and time limits. Opt-in review patches add redacted lines from exact paths of selected quality findings. The operator confirms the preview and the project must independently permit cloud transfer. Retained receipts enter `assist.llm_review` as offline, unverified `model_suggestion` evidence. See the [model advice contract](../../docs/DEFAULT_BUNDLE.md#model-advice-e-bpr10-second-part).

**Implemented third part:** `sarasec signals posthog-errors` fetches one bounded issue page with a project-restricted `error_tracking:read` key. The offline PostHog check imports only issue IDs, fixed statuses and first-seen timestamps as advisory observations. Self-hosted Error Tracking uses a dedicated key and binds the snapshot to the configured HTTPS origin and project. [Error tracking snapshot walkthrough](../../docs/DEFAULT_BUNDLE.md#fetch-error-tracking-issues)

## 8. Runner security, data protection and operations

- **Process execution:** fixed argument arrays, no shell interpolation, allowlisted binaries and command templates, path canonicalization, symlink resolution, temp workspace outside target checkout, no untrusted deserialization, subprocess groups terminated on timeout/cancel, CPU/memory/file/output caps.
- **Repository isolation:** run untrusted PR code only in low-privilege isolated jobs; pin third-party GitHub Actions and scanner downloads; do not use a privileged `pull_request_target` job to execute PR code; restrict GitHub permissions to read by default.
- **Network:** offline by default except declared vulnerability database updates, approved GitHub metadata or opt-in test destinations; proxy environment variables and DNS redirects require validation.
- **Persistence:** SQLite WAL and schema migrations, integrity checks, retention of findings/run metadata, short-lived raw artifacts only when necessary, redacted logs, backup/export and repair procedure; remote API deployment must authenticate callers and isolate project access.
- **Versioning:** semantic config schema, adapter capability version, engine version/ruleset hash, reproducible synthetic fixtures, SBOM and dependency pinning for the workbench itself.
- **Telemetry:** no automatic product analytics in the tool; log operational failures without source snippets or credentials.
- **Reliability:** safe cancellation, interrupted-run recovery, idempotent imports, atomic state writes, retention pruning and deterministic serialization/sorting.

## 9. CLI, reports and coding-agent handoff

Illustrative CLI (names and help must be finalized in implementation):

```bash
sarasec targets list
sarasec config validate --target demo-app
sarasec plan --target demo-app --profile standard --dry-run
sarasec run --target demo-app --profile fast
sarasec run --target demo-app --profile standard --base origin/main --head HEAD
sarasec findings list --target demo-app --new-only
sarasec export --run-id RUN_ID --format agent-json --out ./reports/fix-brief.json
sarasec export --run-id RUN_ID --format markdown --out ./reports/report.md
sarasec tui
```

Required exports: **JSON** (canonical), **Markdown** (human/agent brief), **SARIF** when supported; a concise CI summary always available without GitHub's advanced scanning features. Agent-ready findings include: scope, direct file/span links, rule/test references, observed failure, reproducible command or synthetic fixture, expected invariant, suggested investigation, acceptance tests and recheck command. The export must **not** suggest that an unverified AI claim is a proven vulnerability.

The platform's repository remains read-only during a scan. Exporting reports writes to an operator-selected report directory, never silently to target source. Configuration edits are explicit operator actions in the workbench's own configuration store.

## 10. Public repository presentation and documentation — mandatory deliverable

The canonical public-facing name is **SaraSec Quality Workbench**, repository slug **`sarasec-quality-workbench`**, Python distribution **`sarasec-quality-workbench`**, import package **`sarasec`**, and executable **`sarasec`**. Do not use the former generic working name as the published project identity. The GitHub repository root README is its **landing page**; do not build a React dashboard or a separate promotional website.

- **README first screen:** precise one-sentence value proposition for deterministic verification of AI-assisted code; explicit status; 3–5 immediately scannable capabilities; safety guarantee (read-only against target code); quick navigation. Use readable Markdown and restrained visuals rather than decorative GIFs, fake badges, AI-generated marketing copy or exaggerated claims.
- **Demonstrate the product:** publish **authentic, current screenshots** of the running Textual TUI, using synthetic fixture targets and sanitized findings. Show Targets, Modules/toggles, Scan/Progress, Findings/Baseline and a Finding Detail/Agent Brief. A modest, optional demo recording is acceptable once the workflow functions; screenshots and short captions are preferable to a heavy video.
- **No fabricated visuals:** before the corresponding UI exists, the README must visibly mark screenshots as upcoming and may show a labelled terminal wireframe or Mermaid architecture diagram. Never present an illustration, mockup, or fixture count as a live screenshot or production result. Replace the notice and embed the images when actual screenshot artifacts have been reviewed.
- **Onboarding:** README must offer a tested Windows/Linux install route, `sarasec tui`, CLI equivalents, a safe demo target, explanation of `fast`/`standard`/`deep`, a first-run walkthrough, and a meaningful sample of agent-ready output. Commands that are not yet implemented must be labelled as planned, not executable.
- **Discoverability:** predictable documentation index (`docs/README.md`) leading to Quick Start, Configuration & Module Modes, Scanner Prerequisites, CI & Baselines, Architecture/Adapter Development, Privacy/Safety, and Troubleshooting. Keep docs versioned with code; use relative working links and compact Mermaid diagrams when useful.
- **Trust and portfolio credibility:** include architecture overview, tech stack and rationale, threat/safety boundaries, supported languages, limitations, actual CI badges only when wired, tests and reproducible demo fixtures. Document how to run the project's own checks and contribute. Never include private target architecture, unresolved vulnerabilities, organization secrets or real user information in the repository.
- **Maintenance:** capture or update screenshots in each PR changing a documented UI flow. Use stable size/theme, scrub usernames/tokens/URLs and verify GitHub renders images at normal widths. A reproducible capture guide and fixture data live under `docs/SCREENSHOTS.md`.

**Definition of done:** a developer who has never seen the project can understand its purpose in under a minute, launch a real safe demo from the README when V1 is functional, locate the relevant module toggles, inspect a finding, and identify the matching CI policy—without navigating a broken link or encountering an invented feature.

## 11. Implementation PR sequence

| PR | Work package | Prerequisites / exit criteria |
|---|---|---|
| **E-BPR01** | Core package, project identity and `sarasec` CLI, initial README/docs index, strict manifest schema, target registry, profiles, CLI `plan`, SQLite migrations and deterministic fixtures | No network by default; invalid configs rejected; identical plan serializes identically; CI green. |
| **E-BPR02** | Safe execution adapter, cancellation, timeouts, statuses, report store, normalizer, privacy redaction | Hostile filenames/output tests; scan failures distinguishable from findings; no target-source modification. |
| **E-BPR02a** | Plugin host foundation: trusted explicit registration, descriptor/config validation, version compatibility, shared registry and dry-run | After E-BPR01/E-BPR02; implement the [plugin standard](../../docs/PLUGIN_STANDARD.md) and conformance fixture. No automatic install, network or plugin-owned policy. |
| **E-BPR02b** | Integrate external plugin checks with bounded runner, findings, CLI/TUI and policy inputs | After E-BPR02a; enforce available isolation, preserve existing status/exit semantics, reject malformed output and test cancellation/read-only boundaries. Do not mark plugin isolation as supported where not enforceable. |
| **E-BPR03** | Default-bundle CI artifact ingestion, Ruff, mypy, TypeScript/ESLint and test/coverage plugins | After E-BPR02a/E-BPR02b. Use the shared plugin contract, preserve existing check keys via aliases, and verify accurate provenance, no false lint equivalence and no-tests/skipped not green. |
| **E-BPR04** | Default-bundle TruffleHog, OSV-Scanner and Semgrep plugins, synthetic rule fixtures | After host conformance; pinned scanner versions, controlled vulnerable examples, redacted secrets; no privileged bundled-plugin bypass. |
| **E-BPR05** | Baseline differ, waivers, deterministic policy/exit codes, portable exports, GitHub Actions integration | New/regressed findings block under explicit policy; existing debt tracked; error returns incomplete. Compare plugin findings only with compatible plugin, rule, config and scope provenance; required unavailable checks are incomplete. |
| **E-BPR05a** | End-to-end plugin integration and versioned conformance suite | After E-BPR02b/E-BPR05 and TUI module registry. The same suite exercises a default-bundle plugin and a synthetic independently packaged plugin; verify identical CLI/TUI/CI plans and verdicts, core-only install, upgrade, removal, incompatible version, missing tool, partial runs, aliases and baseline drift. |
| **E-BPR06** | Architecture/complexity/duplicate/test-integrity modules and selective mutation runner | Synthetic false-positive and positive coverage; bounded execution; per-target thresholds. |
| **E-BPR07** | Trivy container/IaC and performance-budget artifact adapter | Only applicable files analyzed; missing artifacts classified honestly. |
| **E-BPR08** | Schemathesis API contracts and explicit ownership/persona tests | Isolated target allowlist and budgets verified; deliberate BOLA fixture detected; production refused. |
| **E-BPR09** | Curated Nuclei DAST and Promptfoo red-teaming modules | Curated Nuclei DAST is implemented with two GET-only templates, off by default, dry-run scope/budgets, synthetic HTTP/HTTPS tests and no destructive templates. Promptfoo synthetic literal-assertion cases, a positive control, token/cost dispatch reservations, external opt-in and local gateway tests are implemented. Usage/billing remain gateway-reported, not independently verified. |
| **E-BPR10** | Local/cloud advisory AI adapters and optional read-only PostHog ingestion | No source upload without opt-in; suggestions nonblocking; least-privilege PostHog scopes. |
| **E-BPR11** | Optional thin remote coordinator, shared runner protocol and authenticated artifact sync | Version 1 run summaries, retention, project-scoped authentication and explicit CLI sync are implemented. The service stores summaries and leaves execution and policy on the runner. See the [coordinator guide](../../docs/REMOTE_COORDINATOR.md). |

TUI implementation runs in parallel after E-BPR01; see [`frontend.md`](frontend.md). Plugin-specific packs, including a separately maintained Rust/GIS pack, follow the host and conformance milestones; they are not core dependencies or part of the base release claim. Until the host is implemented, plugin examples and commands remain planned.

## 12. Global acceptance criteria

- [x] Fresh Linux and Windows CI environments install the workbench, run `plan`, `fast`, `standard` and export with the documented offline fixture, and launch the installed TUI in a real terminal. The TUI test verifies that the first screen renders and Ctrl+Q exits. [Installed CLI walkthrough](../../tests/unit/test_bundle_cli.py) and [interactive terminal smoke test](../../tests/test_tui.py)
- [ ] The public GitHub README has clear truthful positioning, tested Quick Start, linked docs and genuine screenshots for completed TUI screens; no fake demo results, broken links or private target data.
- [ ] README, guides and screenshot gallery are updated in the same PR as relevant CLI/TUI workflow changes.
- [ ] Workbench checks **never alter target application source** or generate fixes. Ruff reports findings without applying fixes even when target configuration enables them. [Ruff tests](../../tests/unit/test_bundle_python_checks.py) and [Windows AppContainer tests](../../tests/unit/test_windows_appcontainer.py)
- [ ] Every check and optional integration is togglable and visible per target; `off`, error and not-applicable are distinct from pass.
- [x] A synthetic separately packaged plugin can register, plan, run and report through the same CLI/TUI/CI engine without changing policy; required unavailable plugins and incomplete plugin checks cannot pass CI. [Plugin integration contract](../../tests/contract/test_plugin_integration.py)
- [x] Verified Git renames preserve existing debt. Scanner drift, all-skipped suites, and missing required artifacts remain incomplete. [Rename tests](../../tests/unit/test_baseline_diff.py), [policy tests](../../tests/unit/test_policy_engine.py), and [JUnit and coverage artifact tests](../../tests/unit/test_bundle_tests_coverage.py)
- [x] Pull-request policy uses deterministic checks. Advisory AI and PostHog outcomes do not change gate decisions. Missing required evidence and checkout integrity errors still make runs incomplete. [Policy engine tests](../../tests/unit/test_policy_engine.py), [advisory tests](../../tests/unit/test_advice.py) and [PostHog tests](../../tests/unit/test_posthog.py)
- [ ] A synthetic secret, known vulnerable dependency, unsafe code pattern, broken ownership fixture and bad test outcome are found by the appropriate adapters.
- [ ] No production dynamic scan can be invoked via CLI, TUI, CI or remote API. Manifest validation rejects a declared production environment before CLI planning or execution in all four contexts. [CLI preflight tests](../../tests/unit/test_cli_policy.py)
- [ ] Secrets, real user content and private-source payloads are not uploaded to the workbench store or LLM providers by default.
- [x] CLI and terminal TUI use the **same** configuration, planner, runner, state and policy services. [Architecture overview](../../docs/ARCHITECTURE.md) and [CLI/TUI/CI contract](../../tests/contract/test_plugin_integration.py)
- [x] Repeated PR checks on the same evidence and policy date produce the same exit code, report digest, verdict and agent tasks. The brief identifies each blocking finding, its source location and expected invariant. [CI contract](../../docs/CI_AND_BASELINES.md) and [CLI policy and export tests](../../tests/unit/test_cli_policy.py)

## 13. Tool references

Tool documentation: [OSV-Scanner supported lockfiles](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/), [Textual](https://textual.textualize.io/guide/app/), [PostHog API scopes](https://posthog.com/docs/api/scopes).
