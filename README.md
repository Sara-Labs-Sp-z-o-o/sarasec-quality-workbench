# SaraSec Quality Workbench

**A deterministic quality gate for AI-assisted software development.**  
Find problems, explain them, and block regressions. Let coding agents implement the fixes.

**Terminal-first · Read-only against target source · Local-first · CI-compatible**

> **Project status: early development.** SaraSec can validate manifests, register targets, preview plans, and run registered checks in a bounded runner with stored, redacted reports. A first-party quality bundle provides Ruff and mypy checks and ingests TypeScript, ESLint, test and coverage reports; it must be registered explicitly. The TUI supports target selection, session-only module drafts, plan preview and local runs. Policy evaluation, baselines, exports and live run progress are not implemented. Missing or unavailable checks are reported as incomplete. Scanner commands are refused where a supported sandbox is unavailable, including Windows. See the [bundle guide](docs/DEFAULT_BUNDLE.md) and [known limitations](CONTRIBUTING.md#known-limitations-and-test-gaps).

![SaraSec modules screen with check modes](docs/assets/screenshots/02-modules.svg)

*The modules screen for the synthetic demo target before bundle registration. Changes here are session-only.*

## Why SaraSec?

AI-generated code can look plausible while introducing broken assumptions, weak tests, unsafe authorization, unnecessary complexity or subtle regressions. SaraSec is designed to give developers one reproducible place to verify that code **before it is merged**.

The planned core coordinates verification, normalizes findings, compares them with an approved baseline and prepares evidence for a coding agent. Plugins integrate existing linters, type checkers, tests and security scanners. The first-party bundle provides common quality checks; optional plugins can cover additional stacks. **SaraSec does not rewrite target code.**

| Verify | Investigate | Control |
|---|---|---|
| **Quality** — types, lint, tests, coverage, complexity, architecture | **Security** — secrets, dependencies, SAST, APIs and authorized dynamic checks | **Workflow** — module toggles, profiles, baselines, CI gates and agent-ready exports |

## How it works

```mermaid
flowchart TB
    R[Local repository or CI checkout] --> P[Planner + target configuration]
    P --> Q[Quality plugins]
    P --> S[Security plugins]
    P --> A[Optional advisory AI / PostHog signals]
    Q --> F[Normalized findings + evidence]
    S --> F
    A --> F
    F --> B[Baseline comparison + deterministic policy]
    B --> T[Textual terminal dashboard]
    B --> C[CLI / GitHub Actions result]
    B --> E[Agent-ready remediation brief]
    E -.-> X[Coding agent changes source in target repository]
    X -.-> R
```

This diagram includes planned baseline, policy, CI and export features. The implemented CLI and TUI share the planner, runner and plugin contracts; the TUI is an operator interface, not a separate service.

## Terminal experience

The initial UI is a keyboard-driven [Textual](https://textual.textualize.io/) application focused on clarity, not decoration. This is a **wireframe, not a screenshot**:

```text
SARASEC QUALITY WORKBENCH       target: sample-app   profile: standard
[Targets] [Modules] [Run] [Findings] [History] [Settings] [Help]
-------------------------------------------------------------------
 MODULE                          MODE         RESULT
 Python lint                     AUDIT        0 new issues
 Type checking                   GATE         1 new issue
 Secret scanning                 GATE         passed
 Dependency scanning             AUDIT        2 existing
 API contract tests              OFF          not run
 AI review                       OFF          advisory only
-------------------------------------------------------------------
 Space: change mode    Enter: configure    R: plan/run    ?: help
```

Every registered module can be configured independently. A local toggle does **not** silently change a version-controlled GitHub Actions policy. Advisory AI and PostHog suggestions cannot fail a PR on their own.

## Screenshots

![SaraSec read-only plan preview showing checks and availability](docs/assets/screenshots/03-plan.svg)

*The read-only plan preview before bundle registration; opening this screen does not run checks.*

These captures are exported from the running Textual app. See the [capture and privacy checklist](docs/SCREENSHOTS.md).

## Quick start

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/). The CI configuration runs checks on Linux and Windows. Scanner commands run inside an OS sandbox that keeps the target read-only and blocks the network (`sandbox-exec` on macOS, bubblewrap on Linux); where none is available, including Windows for now, they are refused rather than run unconfined.

**Available now:**

```bash
uv sync
uv run sarasec config modules
uv run sarasec config validate --manifest examples/targets/demo/sarasec.yaml
uv run sarasec targets add examples/targets/demo/sarasec.yaml
uv run sarasec targets list
uv run sarasec plan --target demo-app --profile fast --dry-run
uv run sarasec plan --target demo-app --profile standard --json
uv run sarasec run --target demo-app --repo . --profile fast   # unavailable checks make the run incomplete
uv run sarasec runs list
uv run sarasec tui
```

Plugin packages are registered explicitly, pinned to a digest you have reviewed. Registration reads the package's `sarasec-plugin.yaml` descriptor only: it downloads nothing and runs no plugin code. Declared permissions are requests, not grants, and checks stay disabled until a manifest enables them. The synthetic sample package from the conformance fixture:

```bash
PKG=src/sarasec/plugins/conformance/sample-plugin
uv run sarasec plugins validate $PKG
uv run sarasec plugins add $PKG --digest "$(uv run sarasec plugins digest $PKG)" --dry-run
uv run sarasec plugins add $PKG --digest "$(uv run sarasec plugins digest $PKG)"
uv run sarasec plugins list
uv run sarasec plugins show org.example.sample
uv run sarasec plugins schema > plugin-descriptor.v1.json
```

The first-party quality checks (Ruff, mypy, and ingestion of TypeScript, ESLint, JUnit test and coverage reports) ship as a bundled plugin. Registering it is the same explicit, digest-pinned step and enables nothing by itself; once registered it takes over the existing `quality.*` keys. See the [default bundle guide](docs/DEFAULT_BUNDLE.md) for the report commands, settings and what each result means:

```bash
uv run sarasec plugins bundle list
uv run sarasec plugins bundle add
```

`examples/targets/demo/sarasec.yaml` is a synthetic target. Registered targets are stored in a local SQLite database under your user data directory (override with `SARASEC_HOME`).

In the TUI, use the arrow keys and Enter to select a registered target. Focus moves to the profile selector; press Enter to open it. The selected profile is not saved; it is used for plan previews and explicitly started local runs. Press `?` for help, `Ctrl+P` for the command palette, and `Q` to quit. The TUI can launch a local plan and show module results; detailed findings and live progress are not yet available.

Press `M` after selecting a target to preview its modules, registered plugin checks and integrations. Use `/` to filter, Tab to return to the list, and Space to cycle the selected mode. The Provider / status column shows which plugin supplies a check and whether it is available. An aliased check appears under its built-in name; if a profile explicitly selects the plugin ID as a separate check, that entry also appears. Select a plugin-backed check and press Enter to inspect its descriptor and edit its settings as a JSON object. Settings use the shared plugin validator. In the details screen, use Tab to move between the settings field and scrollable details. `D` shows a colored diff, `V` validates the draft, and `R` rolls back all session changes after confirmation. You can also press `R` from the diff screen. These edits exist only in the current session: they are not saved, do not change CI policy, and are discarded when leaving the screen. The plan preview uses the saved manifest, not the draft. Module configuration persistence is not implemented yet.

Press `P` to preview the plan for the selected profile in the local context. It uses the saved manifest, so session-only module drafts are not included. The preview separates planner decisions from adapter availability, shows the network settings, and runs no checks. Scroll to see the full plan and press Escape to return. Press `R` from the plan to enter an explicit checkout directory and start the saved plan. The run uses the shared sandboxed runner and stores its report; Ctrl+X requests cancellation. This first launcher refuses plans with network-enabled checks and does not show live progress. The CLI `plan` command above provides the corresponding dry-run plan.

**Planned, not yet executable:**

```bash
uv run sarasec findings list --target demo-app --new-only
uv run sarasec export --run-id RUN_ID --format markdown --out ./reports/report.md
```

Exit codes: `0` complete and passed, `2` required checks incomplete or unavailable, `3` invalid configuration, `130` cancelled. Code `1` (policy blocked) arrives with the policy engine.

The demo manifest is synthetic. The bundle guide describes scanner prerequisites, report inputs, and limitations.

## Verification profiles

| Profile | Purpose | Expected checks |
|---|---|---|
| `fast` | Rapid developer feedback | Changed-file lint/types, secrets and low-cost configured checks |
| `standard` | Pull-request quality gate | Relevant tests, coverage, SAST, dependencies and deterministic policies |
| `deep` | Deliberate detailed examination | Optional fuzzing, authorized staging DAST, prompt testing, mutation sampling and advisory review |

The `deep` profile does **not** by itself authorize network scanning. Dangerous or network-active operations require explicit allowlisted targets, synthetic identities and bounded budgets.

## What blocks a pull request?

The planned baseline-aware policy will block new or regressed violations under approved deterministic rules, rather than forcing an entire legacy codebase to be clean on day one. Baseline comparison and policy enforcement are not implemented yet. Scanner failures and missing tests are reported as **incomplete**, not passed. The intended policy will keep existing issues visible and require deliberate review for critical-risk overrides.

AI recommendations and PostHog signals are advisory; they can be copied into an agent-ready brief, but are not trusted as proof of a vulnerability.

## Modular scanner stack

The default bundle uses first-party plugins around tools with existing ecosystems; the quality checks are implemented and the security checks are planned. Additional packages can be installed separately. Each check is independently configurable, and bundled plugins use the same host contract and policy as external plugins:

| Focus | Planned adapter examples |
|---|---|
| Code quality | Implemented: Ruff, mypy, TypeScript, ESLint, test results, coverage. Planned: architectural rules |
| Security | Planned: TruffleHog, OSV-Scanner, Semgrep, Trivy |
| Authorized deeper tests | Planned: Schemathesis, Nuclei, Promptfoo |
| Optional intelligence | Planned: local Ollama-compatible and explicitly enabled cloud LLM providers, PostHog signals |

SaraSec favors reusing each target's existing toolchain and artifacts over installing competing linters or pretending coverage proves correctness.

## Project structure (target)

```text
sarasec-quality-workbench/
├── README.md
├── pyproject.toml
├── src/sarasec/
│   ├── core/              # planner, runner, schema and policy
│   ├── plugins/           # registry and shared host contracts
│   ├── bundle/            # first-party plugin bundle and its digest lock
│   ├── findings/          # normalized evidence and exports
│   ├── cli/               # automation-facing commands
│   └── tui/               # Textual console
├── tests/                 # synthetic fixtures and contract tests
├── docs/                  # guides and real TUI screenshots
└── CONTRIBUTING.md        # development and review conventions
```

## Safety and boundaries

- SaraSec **does not patch, rewrite or automatically fix** a target repository.
- It does not replace server-side authentication, consent, authorization or session limits in a target application.
- Production DAST and unrestricted network scanning are forbidden; active checks are constrained to explicitly permitted, synthetic environments.
- Private source is never sent to an external AI service without explicit per-project permission.
- Reports must not disclose secret values, customer information or identifying source content unnecessarily.
- No SaaS account, cloud server or web interface is required for local/CI use.

## Documentation

- [Documentation index](docs/README.md) — where to start and how the docs are organized
- [Architecture overview](docs/ARCHITECTURE.md) — core packages, scanner execution, policy and privacy boundaries
- [Plugin standard](docs/PLUGIN_STANDARD.md) — interface and safety requirements for optional independently distributed checks
- [Default quality bundle](docs/DEFAULT_BUNDLE.md) — the bundled Ruff, mypy, TypeScript, ESLint, test and coverage checks
- [Contribution guidelines](CONTRIBUTING.md) — review expectations and reproducible changes
- [Screenshot and demo capture guide](docs/SCREENSHOTS.md) — genuine, sanitized images and repeatable demo data

## Roadmap and contribution

The CLI/configuration engine, bounded runner, plugin host and first quality bundle are implemented; baseline-aware policy and CI integration remain planned. The planned milestones verify bundled and independent plugin results across CLI, TUI and CI. More expensive testing, independently distributed plugins and AI assistance are optional add-ons with explicit safety controls. See the two engineering specifications for the full PR sequence.

The detailed engineering implementation plans are maintained in a separate planning bundle and should be reviewed before publishing sensitive target-specific material. This is a **portfolio-first engineering tool** with reusable architecture. It is designed to be genuinely useful across repositories, without introducing premature SaaS billing, tenants or a promotional website.

*SaraSec Quality Workbench — verify the change, then trust the merge.*

## Contributors

- **Victor** — project ideation, product direction, frontend and UX, and code review.
- **Francis** — backend design and implementation, and code writing.

## License

The project is available under the [PolyForm Noncommercial License 1.0.0](LICENSE). It permits noncommercial use under its terms; uses outside its permitted purposes require a separate license. This is a source-available license, not an open-source license. Third-party dependencies remain under their own licenses.
