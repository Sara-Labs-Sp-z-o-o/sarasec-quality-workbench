# SaraSec documentation

The repository's [root README](../README.md) is the landing page. This index keeps the technical documentation navigable without creating a second website.

## Start here

1. [Project overview and quick start](../README.md) — audience, scope, safety boundaries, and CLI examples.
2. [Architecture overview](ARCHITECTURE.md) — scan pipeline, typed findings, policies, interfaces and trust boundaries.
3. [Screenshot and demo protocol](SCREENSHOTS.md) — synthetic fixtures, privacy requirements, filenames and visual QA.
4. [Contributing](../CONTRIBUTING.md) — review discipline and test expectations.
5. [Plugin standard](PLUGIN_STANDARD.md) — contract for independently versioned checks, trust boundaries, lifecycle and conformance. Registration and bounded execution are implemented; its status section lists what is and is not enforced.
6. [Default bundle](DEFAULT_BUNDLE.md) — the first-party quality checks (Ruff, mypy, TypeScript, ESLint, test results, coverage) and security checks (TruffleHog, OSV-Scanner reports, Semgrep): install, inputs, configuration, outcomes and limitations.
7. [CI, baselines and policy](CI_AND_BASELINES.md) — baseline comparison, thresholds, waivers, exit codes, exports and the GitHub Actions example.
   [Windows scanning](WINDOWS_SCANS.md) covers native AppContainer checks, confinement tests and scanning from a Linux guest.
   [Real security-scanner CI](SECURITY_SCANNER_CI.md) covers verified tool pins, the required execution environment, no-skip integration tests and version updates.

See the [terminal interface guide](TUI_USER_GUIDE.md) for setup and controls. For a downloaded app archive, see [portable app installation](INSTALL_APP.md) and the [0.1.0 release notes](RELEASE_NOTES.md).

See the [terminal UI design guide](TUI_DESIGN.md) for layout, status, and keyboard conventions.

## Operator guides

| Task | Guide |
|---|---|
| Install and run the first demo | [Getting started](../README.md#getting-started), [keyboard walkthrough](TUI_USER_GUIDE.md#plan-and-run-from-the-tui), and [offline CLI walkthrough](DEFAULT_BUNDLE.md#try-the-offline-artifact-demo) |
| Configure check modes and policy | [Bundle modes and settings](DEFAULT_BUNDLE.md#configuration) and [policy and waivers](CI_AND_BASELINES.md#policy) |
| Find the scanners and their prerequisites | [Bundled checks](DEFAULT_BUNDLE.md) and [Windows scanner support](WINDOWS_SCANS.md) |
| Understand what evidence is stored and shared | [Safety and data flow](DEFAULT_BUNDLE.md#safety-and-data-flow), [model advice consent and metadata](DEFAULT_BUNDLE.md#preview-then-explicitly-send-metadata), and [run retention](CI_AND_BASELINES.md#run-retention) |
| Diagnose a failed or incomplete run | [Module outcomes](DEFAULT_BUNDLE.md#what-each-outcome-means), [CI exit codes](CI_AND_BASELINES.md#exit-codes), and [local state recovery](CI_AND_BASELINES.md#recover-local-state-from-a-backup) |
| Upgrade or remove the bundled checks | [Bundle lifecycle commands](DEFAULT_BUNDLE.md#install-upgrade-and-remove) |

## Repository presentation standards

- GitHub root README remains concise: purpose, actual visuals, quick start, high-level architecture and documentation navigation.
- Capture screenshots from working Textual UI using synthetic data. Never use fabricated images to imply that functionality is complete.
- Accessibility: alt text, readable screenshot sizes and text captions.
- CI badges and performance claims appear only after they reflect actual automated runs.
- Do not publish private security findings or real customer data as examples.

**Private material:** target-specific engineering plans and security audit details are maintained outside this repository. Do not commit them, or unresolved vulnerabilities, here.

## Before a public presentation

When the product is ready to share, revisit the README and repository presentation: verify the demo and setup on supported platforms, capture and review current screenshots with synthetic data, update the feature status and architecture, and prepare release notes. Follow the [screenshot and privacy checklist](SCREENSHOTS.md). Keep the repository private until the team decides it is ready for publication.

The [optional run summary coordinator](REMOTE_COORDINATOR.md) guide covers project credentials, retention, and CLI sync.
