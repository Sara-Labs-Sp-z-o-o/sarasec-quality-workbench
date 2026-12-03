# Architecture overview

> **Stage.** The CLI, Textual TUI and CI runs use the implemented planner, runner, baseline comparison, policy evaluation and export services. See the [known limitations](../CONTRIBUTING.md#known-limitations-and-test-gaps) for current boundaries.

SaraSec Quality Workbench is a **local-first, mostly deterministic, read-only verification platform**. Its core provides a CLI, Textual shell and independently launched CI runs; plugins contribute language and domain checks. The default quality and security bundles include Python checks, TypeScript artifact readers, and secret, dependency and SAST checks. Independently distributed plugins can add other stacks.

## Pipeline

```mermaid
flowchart LR
  T[Versioned target manifest] --> P[Planner]
  P --> R[Bounded runner]
  R --> Q[Quality plugins]
  R --> S[Security plugins]
  Q --> N[Normalized findings]
  S --> N
  N --> B[Baseline matcher]
  B --> G[Deterministic policy]
  G --> O[CLI, TUI, CI, agent briefs]
  A[Optional AI / PostHog] -. advisory only .-> N
```

## Core components

| Component | Responsibility | Important boundary |
|---|---|---|
| Target registry/configuration | Typed target manifests, profiles, allowed contexts, module modes | Local UI overrides cannot silently alter approved CI policy |
| Planner | Computes exact check plan and permissions | No implicit production network access |
| Egress broker | Host-side proxy for explicit grants on supported macOS and Linux runners and the [bundled service health check on Windows](WINDOWS_SCANS.md) | The broker enforces host, port, address class and request limits outside the plugin. Direct network access is denied. |
| Runner | Controls subprocesses, timeouts and cancellation; only release-locked offline quality artifact readers may overlap | Scanners cannot modify target source; artifacts are isolated |
| Plugin registry / default bundle | Registers bundled and optional independent check descriptors | The same host contract, permissions and policy apply to all plugins |
| Quality plugins | Run Ruff and mypy, read CI artifacts, and analyze declared architecture boundaries, complexity, duplication and test integrity. Evaluate performance budgets and run selective mutation checks in eligible contexts. | Each check reports its own inputs and coverage. Artifact readers validate the report format and record input fingerprints. CI owns report freshness. |
| Security plugins | Secrets (TruffleHog, offline and unverified, values never stored), dependencies (OSV-Scanner report ingestion) and SAST (Semgrep, pinned rule pack) are implemented; container/IaC configuration (Trivy, offline), persona authorization tests and Schemathesis API contract checks against isolated fixtures are implemented | Active checks require an explicit grant for a declared staging or isolated test environment. Dependency results require a report with packages. |
| Findings store | Normalized location, evidence, severity, confidence, run ID, tool version | Strip secret values and minimize stored source snippets |
| Baseline/policy engine ([guide](CI_AND_BASELINES.md)) | Compare new, existing and regressed findings; evaluate deterministic gates; thresholds and expiring waivers | Tool outages and skipped checks cannot return a passing verdict |
| Advisory integrations | Optional LLM advice and runtime signals | Advisory findings cannot change a deterministic verdict. Optional model code context requires explicit consent. |
| Optional coordinator | Accept and return [run summaries](REMOTE_COORDINATOR.md) through authenticated requests | Runners keep execution and policy evaluation local. Summaries contain status, counts and identifying metadata. |
| CLI / Textual TUI | One shared engine for automation and keyboard-driven workflows | Presentation cannot bypass runner or policy safeguards |

The [plugin standard](PLUGIN_STANDARD.md) defines how separately distributed adapters register checks with the shared engine. Plugin registration (descriptor validation, host API compatibility, pinned digests and the shared registry) and bounded execution of plugin checks are implemented, as is the first default bundle of quality checks (see [the bundle guide](DEFAULT_BUNDLE.md)). Plugin findings are judged by the host policy, never by the plugin (see [CI, baselines and policy](CI_AND_BASELINES.md)). Registering a plugin does not grant permissions or change CI policy.

## Key design decisions

- **Portfolio-first, reusable architecture:** configurable targets and scanner adapters; no hardcoded target paths or required SaaS deployment.
- **Detect, explain, block:** coding agents perform fixes in the target repository. SaraSec never proposes or applies changes directly to source files.
- **Explainable enforcement:** findings carry precise rule IDs, reproduction or fixture context, source location, baseline relation, and agent-ready acceptance checks.
- **Local and CI execution.** Tests and scans run locally or in GitHub Actions. Operators can explicitly exchange summaries through the optional coordinator.
- **No browser frontend:** the TUI is a Textual program and supports keyboard-only use; there is a plain CLI alternative.
- **Versioned interfaces:** scanner adapters must declare capabilities, accepted modes, permissions, version and expected artifacts.
- **Plugin-first checks:** the default bundle is an optional distribution of first-party plugins; the core owns execution and verdicts, while each plugin supplies checks without a private policy engine.

## Operator workflow

1. Select a target repository or a bundled demo fixture.
2. View available checks and choose off, audit or gate where policy permits.
3. Preview the exact execution plan and any network permissions.
4. Run a fast/standard/deep profile within limits.
5. Inspect evidence and baseline changes, then export an agent-ready remediation brief.
6. Use a coding agent to implement fixes in the target repo; re-run checks and compare.

## CI quality gate semantics

A baseline contains reviewed existing findings. Newly introduced and regressed high-confidence deterministic issues can fail a PR according to versioned policy; existing findings remain visible. Critical exceptions require explicit policy approval. A scanner failure is **incomplete**, not a pass. AI and product telemetry remain advisory.

## Security model

The runner gives checks a private workspace and blocks writes to target files. Supported native Windows checks read from staged inputs in AppContainer. Operators explicitly save configuration revisions or export reports. The workbench redacts recognized secrets from normalized findings. Model advice uses diagnostic metadata by default, with separate consent for optional code context. Active checks require explicit scope and budgets for staging or isolated test environments.
