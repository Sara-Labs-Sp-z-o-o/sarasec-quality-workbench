# SaraSec Quality Workbench — Terminal UI (Textual)

**Implementation specification | v1.0 | 2026-11-07**  
**Repository:** same new `sarasec-quality-workbench` repository as the engine  
**UI technology:** **Python Textual, terminal-only** (no browser/React interface)  
**Core dependency:** [`backend.md`](backend.md)  
**Role:** fast, keyboard-first operation of **all configurable verification modules**, policy and findings.

## 1. Product and usability contract

The interface serves one developer working in local Git repositories and occasionally running CI checks. It should feel like a reliable developer utility: fast navigation, dense readable information, predictable keys, minimal decoration, no marketing-style graphs, no vanity security scores.

A developer must be able to start with `sarasec tui` and, **without editing YAML**, accomplish the following:

1. Select a configured repository and inspect its actual status.
2. See **every available check and advisory integration**, its effective mode, availability, origin and last outcome.
3. Toggle an individual module or configure it (modes `off/audit/gate` for deterministic checks; `off/advisory` for AI/PostHog; `off/on` for optional CI/GitHub integrations).
4. Select `fast`, `standard` or `deep`, inspect the exact plan and launch safe permitted checks.
5. Follow progress, inspect scanner errors, cancel running checks and re-run a selected module.
6. Inspect **new vs. existing vs. regressed** findings and open local source locations.
7. Export an **agent-ready remediation brief** and a deterministic CI report, without modifying target code.
8. Inspect/adjust AI provider permission and budgets, PostHog read-only integration and network-test allowlists.

The UI calls the same in-process application services and typed schemas as CLI and CI. It does not implement its own scan logic, separate database rules or permission shortcuts.

## 2. Navigation and screen structure

| Screen | Contents | Primary actions |
|---|---|---|
| **Home / Targets** | Configured repositories, last verified commit, status, timestamp, scanner coverage, backlog counts | Open target, add/import manifest, switch profile, validate config |
| **Modules** | Grouped list of every quality/security/AI/signal module, effective mode, last result, supported contexts | Toggle, edit mode/settings, inspect dependencies and source of configuration |
| **Plan / Launch** | Exact checks to run, local paths, allowed network hosts, request/token/time budgets, estimated impact | Dry-run, approve manual active tests, run selected profile |
| **Run Monitor** | Current and completed checks, elapsed time, per-module status, recent sanitized log lines, progress counters | Cancel, open log, retry eligible failed check, export partial run |
| **Findings** | Filterable table, severity, confidence, module, baseline relation, location, status | View evidence, jump to file/line, copy command, export agent brief |
| **Finding Detail** | Evidence, rule, exact revision, how reproduced, suggested verification, suppression/waiver trail | Open file, copy agent brief, suppress with reason/expiry, inspect related findings |
| **History / Compare** | Runs by branch/commit/profile, module coverage, config digest, changed findings | Compare base/head, open run, re-export |

| **Settings** | Target settings, profile definitions, scanner adapters, network controls, AI, PostHog, storage | Edit via typed forms, validate, save/rollback, show effective config |
| **Help / Diagnostics** | Shortcuts, tool inventory, versions, missing binaries, readiness, offline status | Copy diagnostics, view docs |

A terminal *screen* is not a new service. All target state and findings come from backend contracts defined in `backend.md`.

In History, use `B` to pin a stored run as the reference and `C` to compare a second run. The view displays recorded outcomes and coverage. Press `F` to inspect stored finding counts by severity and baseline relation, `R` to open the reference, or Enter to open the selected report. This view does not reclassify findings or reevaluate policy.

## 3. Terminal experience

Follow the [terminal UI design guide](../../docs/TUI_DESIGN.md) for layout, visual hierarchy, status colors, keyboard conventions, and compact layouts. Use its shared table patterns for reports and selectable rows.

Suggested initial full-screen layout:

```text
SARASEC QUALITY WORKBENCH  | target: demo-app | profile: standard | HEAD: abc1234
[Targets] [Modules] [Run] [Findings] [History] [Settings] [Help]
-----------------------------------------------------------------------
MODULE                           MODE     LAST RESULT        STATUS
QUALITY
> Ruff / Python lint              AUDIT    0 new              ready
  mypy / Python types             AUDIT    2 existing         ready
  TypeScript typing               AUDIT    passed             ready
  ESLint                           AUDIT    not configured     warning
  Test integrity                   AUDIT    review required    ready
SECURITY
  TruffleHog secrets               AUDIT    passed             ready
  OSV dependency vulnerabilities   AUDIT    1 new              ready
  Semgrep SAST                     AUDIT    2 existing         ready
  API authorization                OFF      not run            optional
AI & SIGNALS
  LLM code review                  OFF      not run            optional
  PostHog signals                  OFF      not run            optional
-----------------------------------------------------------------------
[Space] change mode  [Enter] configure  [/] search  [P] profile
[R] plan/run  [F] findings  [E] export  [?] help  [Q] quit
```

This is an informational mockup; the UI must render actual state, not hardcoded statuses. Prefer a clear text palette and symbols that remain understandable in terminals without rich Unicode support. **No animated effects or decorative dashboards.**

### Interaction requirements

- On forms, Up and Down move focus between fields and buttons in the same order as Tab and Shift+Tab. Enter opens a closed dropdown, confirms an open dropdown option, advances from a text input, or activates the focused button. With a dropdown open, arrows move through its options and Escape closes it. Left and Right continue to move the caret inside text fields.
- Keyboard navigation is complete: arrows/`j,k` (optional), `Tab` between panes, `Enter` inspect/edit, `Space` cycle permitted mode, `/` search, `Esc` back, `?` help, `Q` quit where safe.
- Context-sensitive actions show a visible shortcut reference; destructive administrative changes use an explicit confirmation step.
- Focus and selection must remain stable when modules update during scanning; sortable columns and filters need predictable behavior.
- Width-adaptive layout works at approximately 80 columns; larger terminals may show more detail. A narrow terminal keeps functionality through stacked/detail views.
- Support Windows Terminal/PowerShell, Linux terminals and SSH. Use full-screen Textual mode rather than relying on inline-only behavior; provide a `--no-color`/plain CLI fallback.
- Keyboard input never triggers a hidden execution: toggling configuration and launching a scan are separate actions.
- UI must not freeze during scans: async tasks receive events from the runner and are safely cancelled on explicit action.

## 4. Module management: the primary feature

The Modules screen is an authoritative representation of **all installed workbench capabilities**. The list is generated from the common registry of default-bundle and independently installed plugin descriptors, not a handwritten second list. The host also displays a required but unavailable configured check as unavailable/incomplete; an absent optional package is not presented as an installed plugin. Plugin installation, modes and CI policy are separate concerns.

Press `/` in Modules to filter by the check key, registered check ID, or display title.

Each row shows at least: `key`, `display_name`, `category`, `current_mode`, `inherited_from`, `availability`, `last_result`, `last_run_sha`, `context_support`, `estimated_cost` and `requires_network`.

Planned first-party module keys (identical to `backend.md`), preserved as aliases during migration to package-scoped plugin IDs:

| Group | Modules |
|---|---|
| **Quality** | `quality.ruff`, `quality.mypy`, `quality.typescript`, `quality.eslint`, `quality.tests`, `quality.coverage`, `quality.architecture`, `quality.test_integrity`, `quality.complexity`, `quality.duplication`, `quality.mutation_smoke`, `quality.performance_budget` |
| **Security** | `security.secrets`, `security.dependencies`, `security.sast`, `security.containers_iac`, `security.api_contract`, `security.authorization`, `security.dast` |
| **AI** | `ai.prompt_redteam`, `assist.llm_review` |
| **Signals** | `signals.posthog` |
| **Integrations** | `integrations.ci_artifact_ingest`, `integrations.github_feedback` |

Additional adapters must appear automatically after registration, with clear capability and permission metadata. Core mechanisms (finding database, policy, identity validation, config integrity) are always active and are not misrepresented as optional scanner toggles.

### Module mode workflow

1. **Off -> Audit:** explain expected resources, dependencies and next context; update configuration only on explicit `Save`.
2. **Audit -> Gate:** preview current baseline, proposed rule threshold, affected CI contexts and expected consequences; require a deliberate confirmation and policy owner. Do not offer `gate` for LLM or PostHog modules.
3. **Audit/Gate -> Off:** show whether this change will make a required CI context incomplete or change version-controlled policy; write a diffable config revision, never silently hide existing findings.
4. **Network-active enablement:** require environment, endpoint allowlist, data class, synthetic test identities, request/time/concurrency budget and explicit confirmation. A module can be enabled but absent from a run profile; UI must distinguish these states.
5. **Missing adapter/dependency:** display `unavailable` with install/config instructions. Never show a simulated success; allow config edit but do not launch.

If a setting originates from a version-controlled CI policy, changing a local overlay cannot alter PR enforcement. Display `LOCAL OVERRIDE — CI UNAFFECTED`; allow exporting a proposed config patch to a separate report directory for a coding agent to apply/review.

### Settings editing

Use typed fields for paths, enumerations, integer limits, durations, provider IDs and comma-delimited allowlists. All edits are validated by the backend schema before commit to the workbench configuration store. Show a **before/after diff**, schema version and rollback option; save atomically. No generic raw YAML editor is necessary for the primary workflow, but advanced users can open a documented config path in their preferred editor.

Save local overrides per target as versioned revisions in the workbench's SQLite store, outside the target repository. Each explicit save creates an atomically stored, validated revision; rollback restores a selected prior revision as a new revision so the history remains reviewable. The TUI and CLI resolve effective configuration through the same backend service. Local overrides do not silently change CI policy or the target's version-controlled manifest.

Select a profile on Targets, then open Modules and press `B` to edit its check membership. Use Space to toggle checks and `Ctrl+Enter` to apply the list to the draft. Review it with `D` and save with `Ctrl+S`. The revision applies to local plans. CI continues to use the repository manifest. Adding an active gate prompts for an owner, and network check membership stays in the repository manifest.

Press `U` in Modules to add an empty local profile or change the local default, then review and save the draft. CI profile definitions and defaults continue to come from the repository manifest.

Press `S` on Targets to see the effective settings and their source. The Settings view links to the existing typed editors in Modules and shows configured network ceilings and integration modes.

## 5. Profile selection and execution safety

Press `C` in Plan to preview Local, Pull request, Scheduled, or Manual. Local includes saved local revisions and offers run setup. The other contexts use the repository manifest and are available as previews. Press `D` to inspect configured components and artifacts, network ceilings, plugin provenance, and explicit configuration overrides with redaction. If a local revision prevents the Local plan from opening, Plan can show the repository preview with recovery details.

**Fast:** quick changed-file lint, types, secrets and configured low-cost checks.  
**Standard:** PR-quality determinism, tests, coverage, SAST and dependencies.  
**Deep:** additional enabled complexity, mutation, API, DAST, prompt, AI and signal modules; deep profile alone **does not grant network permission**.

The run preview must include:

- Target path and Git ref/base/head, dirty-worktree warning, effective profile and pinned engine versions.
- Which modules will run and their **effective mode**, exact configuration overrides and estimated artifacts.
- Coverage expectations: known languages/components, source files, test suites, lockfiles and excluded paths.
- Any external network access, destination host, whether it is test/staging, and maximum request/time/token budgets.
- Whether a result can block CI, whether scanner failures count as incomplete, and which output files are produced.

**Run** has a mandatory `Dry run / Plan` preview for network-active or expensive checks. Confirmations require review of concrete destination details, not just clicking an indiscriminate "I agree" prompt. Production/unknown hosts remain ineligible for dynamic scans even when operator requests them.

**Cancellation:** `Ctrl+C` or an explicit action requests graceful termination and then kills child process groups. Keep partial results but mark them `cancelled`/`incomplete`; never turn partially executed checks green.

## 6. Run monitor and diagnostics

The local monitor shows the active check, handled plan entries, and recent recorded outcomes. The activity view (`L`) shows check events, sanitized diagnostics and the latest error from the current run. Press `/` in Activity to filter the retained events as they arrive. Press `Y` to copy all retained events when the terminal supports clipboard requests. The final policy verdict and exportable results become available after the report is saved.

After a completed run with an eligible offline check in error or incomplete, press `T` in the monitor to choose what to retry. Confirm the checkout and press Start to save a separate report. The retry uses the previous plan's check configuration. Other planned checks remain incomplete in the new report.

Use an event-driven monitor showing each adapter's lifecycle (`queued -> running -> done/error/cancelled`) and progress if known. The display must account for checks that emit no progress or time out.

Important details:

- Show **actual** commands/adapter IDs, durations, and analyzed counts; scrub secrets and sensitive content from logs.
- Provide log search, last error summary, full sanitized log in a scrollable pane and `copy diagnostics` action.
- Clear distinctions between `passed`, `findings`, `error`, `disabled`, `not_applicable`, `skipped` and `incomplete`.
- A failed validator that found 0 issues is an error, not a clean scan. A module with 0 analyzed units is `incomplete` unless declared not applicable.
- Press `H` from the run monitor to inspect the target's stored history while the current run continues.
- If GitHub feedback is configured, show whether summary publishing succeeded separately from scan verification.

## 7. Findings, baseline and agent handoff

The Findings screen needs powerful filtering but no visual analytics burden:

`target`, `revision`, `severity`, `confidence`, `category`, `module`, `rule`, `path`, `status`, `new/existing/regressed/resolved/unclassified`, `verified/advisory`.

A detail view must show: one-paragraph explanation, **why this finding exists**, exact evidence/provenance, target branch relation, deterministic reproduction steps (if available), test data requirements, likely impact, remediation guidance, and the acceptance condition a coding agent should satisfy.

Actions:

- Copy file/line and repro command, optionally open in user's editor (`$EDITOR` or configured command, escaped and safely constructed).
- Copy/export structured **agent handoff** as Markdown or JSON to an operator-selected report directory.
- Acknowledge, assign or suppress a finding with owner, reason and expiry. Suppressions are reviewable and do not falsify the underlying scan output.
- Compare two revisions and view regressions independently of changes to scan coverage; changes in scanner/ruleset versions are called out.
- Display model and PostHog suggestions in a visibly **advisory** section; never mix them into confirmed CI-blocking violations.

**Zero findings** is displayed alongside **verified scan coverage**. Avoid labels such as `100% secure` or `AI-clean`.

From Finding Location, press `S` when the report records an unchanged path and line along with matching revisions and clean checkout observations. Older reports without path evidence can still display and copy their stored location. Choose a local checkout root and select **Read committed file**. Source preview requires Git 2.46 or newer so Git can disable lazy fetching. The excerpt comes from the recorded Git commit, with redaction, line numbers and the finding line highlighted.

## 8. AI and PostHog settings screens

### AI review settings

Show local provider first (Ollama-compatible API), available models, scope of code/diff, context size, spend/token ceilings, redaction preview, consent to transmit source externally, and whether network permission is active. Cloud provider activation requires a clear project-specific opt-in and displays the **data boundary** being crossed. Keys are referenced from secure storage; they must never be displayed, copied to logs or persisted in TUI state.

Advisory output must display provider, model, run cost estimate, data-scope summary and supporting evidence links. The TUI may export a fix suggestion as an agent brief, but never invokes a coding agent to modify source.

The plugin editor’s `Ctrl+R` opens an offline request preview. Review the provider, destination, selected data scope, approval settings, and token or cost ceiling in the summary. Press `V` to inspect the exact JSON preview.

### PostHog settings

Let the operator select a project, verify *read-only* connection permissions, choose signal types, ingestion lookback window and retention. Display only sanitized error/scout metadata and links back to PostHog; never import session replays or real user text into local reports. `signals.posthog` remains optional and can be toggled without affecting core scans. The offline preview shows the requested permission scope and the configured bounds. Scope verification still happens in the provider.

## 9. Local-first operation and configuration persistence

- Start with local filesystem manifests and SQLite. The UI does not require a backend HTTP server, network connection or GitHub login.
- Keep operator configuration separate from the target repository by default (standard OS configuration directory); never write automatic patches into the target repository.
- TUI preferences (theme, navigation state, last target) are **not** part of CI policy. Check configuration and baseline decisions are explicit, versioned and hashable.
- When remote coordination is configured in the future, render the **same** models and check statuses; do not fork a second policy system. The coordinator preview shows the metadata and counts from the shared run summary. `V` exposes the exact JSON preview.
- No automatic telemetry from the workbench itself. Existing end-user analytics are outside the tool.

## 10. Real TUI screenshots and operator documentation

The GitHub README serves as the project's landing page. The **Textual interface itself** is what gets photographed; there is no React or separate web application. Screenshots must be taken from functioning code with deterministic synthetic data, not generated mockups.

**Minimum required capture set**, published in `docs/assets/screenshots/`:

| Image | Actual UI state to capture | Caption answers |
|---|---|---|
| `01-targets.png` | Target selector, target status and latest completed run | What is this tool connected to? |
| `02-modules.png` | Complete configurable module list, enabled/off/audit/gate states, inheritance | How do I switch every feature on or off? |
| `03-run.png` | Scan plan or active run with real module progress and failure states | What happens when I execute a scan? |
| `04-findings.png` | Findings sorted by severity and baseline relation: new/existing/regressed | What changed and what blocks my PR? |
| `05-finding-detail.png` | A real synthetic finding with evidence and agent-ready instructions | How do I send a verified problem to a coding agent? |

**Capture discipline:** use a synthetic demo repository and deterministic seeded scan results; normalize terminal dimensions, text scale and theme; remove all real credentials, file paths identifying individuals, source snippets from private targets, webhook URLs, PostHog tokens and any real user data. Crop to the application window, preserve legible text, use informative alt text, and keep images lightweight. CI should verify screenshot files/references exist where declared; visual review verifies they match actual functionality. Keep one small reference scenario to reproduce the gallery after UI changes.

**Docs/UX tasks:** implement an integrated Help screen mirroring README shortcuts; provide a first-run guided path (select target -> configure modules -> preview -> scan -> inspect -> export); show exact CLI equivalents where practical. The README's "Screenshots" section must be refreshed when the associated screen becomes available. Until then, use clear "not implemented yet" labels, not broken image embeds or fictional screenshots.

## 11. PR implementation plan

| PR | Deliverable | Dependency / acceptance |
|---|---|---|
| **E-FPR01** | Textual application shell, command palette/help, target list, profile selection, terminal compatibility smoke tests, README first-run walkthrough | After backend E-BPR01. `sarasec tui` works offline on Windows/Linux; no scanner logic in UI. |
| **E-FPR02** | Full dynamic module list, typed editor, on/off/audit/gate controls, config diff/validate/rollback, reproducible Modules screenshot | Backend module registry and config schema. Every declared capability appears and can be configured; AI/PostHog cannot gate; integration on/off is independent of the policy verdict. |
| **E-FPR02a** | Render plugin-provided descriptors, compatibility and availability in the existing Modules and plan views | After E-FPR02 and backend E-BPR02a/E-BPR02b. Required unavailable checks are visibly incomplete; plugin settings use the same validated configuration and cannot override CI policy. End-to-end parity is verified in E-BPR05a. |
| **E-FPR03** | Plan/preview/launch screen, safe network confirmation, run monitor, cancellation and sanitized logs | Backend runner and security constraints. Ineligible production destinations blocked; scanner errors visible. |
| **E-FPR04** | Findings explorer, baseline comparison, waiver workflow, history, export and agent-ready brief; gallery captures from fixture targets | Backend normalization and baseline policy. No source modifications, complete provenance. |
| **E-FPR05** | AI provider and PostHog configuration, advisory review views, remote coordinator readiness | Backend advisory adapters. Cloud source transfer opt-in and minimal PostHog data permissions tested. |

Implement PRs in small, tested increments; E-FPR01/E-FPR02 should become usable before advanced scanners are complete.

## 12. Acceptance and test matrix

- [ ] A developer can discover, enable, disable, configure and schedule **every registered check** without manually editing YAML.
- [x] The README’s five core screenshots come from the running Textual demo with a synthetic fixture. The capture command reproduces the gallery, and all five screens were reviewed at a 900-pixel display width. [Capture guide](../../docs/SCREENSHOTS.md) and [keyboard and capture tests](../../tests/test_tui.py)
- [x] Disabled, missing, skipped, incomplete and passed states are distinguishable without color in compact and wide result tables. Missing adapters are incomplete and show the reason. [Result rendering tests](../../tests/test_tui_findings.py)
- [x] Keyboard-only operation works on Windows and Linux, including help, filter, save, cancel and export. [Keyboard and onboarding tests](../../tests/test_tui.py) and [run cancellation tests](../../tests/test_tui_run.py)
- [ ] No UI action can launch uncontrolled production DAST/fuzzing or automatically apply code fixes. The Plan and Run shortcuts reject a production network-test environment added to an already selected target's manifest before calling the planner. [TUI scope test](../../tests/test_tui.py)
- [x] Changing local settings cannot silently change protected CI gate policy; publishing results and passing policy remain separate. [Local configuration tests](../../tests/test_tui.py) and [CI behavior](../../docs/CI_AND_BASELINES.md)
- [x] CLI and TUI agree on the plan digest and policy verdict for the same configuration, Git revisions and comparison evidence. The test covers stored and exported baselines at a fixed policy date. [Comparison tests](../../tests/test_tui_run.py) and [CLI/TUI/CI contract](../../tests/contract/test_plugin_integration.py)
- [x] AI and PostHog results show the advisory label, source evidence and the module's recorded data scope. Offline previews show the destination, model advice approval requirements and PostHog request bounds. [Advisory results tests](../../tests/test_tui_findings.py) and [request preview tests](../../tests/test_tui_plugins.py)
- [ ] Scanner output, filenames, PR messages and model text cannot execute terminal escape sequences or escape into a subprocess command.
- [x] Run-screen tests cover asynchronous progress for overlapping checks, cancellation, partial failure, invalid setup, and storage failures. [Run-screen tests](../../tests/test_tui_run.py)
- [x] A keyboard-only fixture workflow selects a target, saves a check mode, previews the plan, runs the check, uses a stored baseline to inspect a new failure reported in synthetic JUnit and exports the run’s agent brief. Audit findings leave the brief’s fix list empty. [Keyboard walkthrough](../../tests/test_tui.py) and [blocking brief tests](../../tests/unit/test_export.py)

## 13. Source and contract references

The definitive workbench scanner keys, data model, policy and safety requirements are defined in [`backend.md`](backend.md). [Textual application guide](https://textual.textualize.io/guide/app/) documents the terminal application approach.
