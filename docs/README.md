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

See the [terminal UI design guide](TUI_DESIGN.md) for layout, status, and keyboard conventions.

## Documentation deliverables as implementation progresses

Add these focused guides when their underlying commands have been implemented and tested:

| Guide | Must answer |
|---|---|
| Getting started | Windows/Linux install, prerequisites, first safe demo scan, uninstall |
| Configuration | target manifests, profiles, effective config, toggles, local overrides versus version-controlled CI policy |
| Scanners and capabilities | which binaries are needed, supported inputs, skipped/unavailable behavior, runtime budgets |
| Architecture | typed contracts, adapters, runner isolation, SQLite lifecycle, plugin extensibility |
| Safety and privacy | data classifications, no-source-writes rule, advisory AI sharing, staging test permissions |
| Troubleshooting | missing scanners, invalid config, unavailable tool, offline behavior, crash/report recovery |

Every guide should use copy-pasteable tested commands, a clear applicability/version statement, and links back to the relevant reference documentation. Do not add dead-end navigation entries for pages that do not yet exist.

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
