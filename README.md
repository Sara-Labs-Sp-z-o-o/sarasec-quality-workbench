# SaraSec Quality Workbench

[![CI on dev](https://github.com/Sara-Labs-Sp-z-o-o/sarasec-quality-workbench/actions/workflows/ci.yml/badge.svg?branch=dev&event=push)](https://github.com/Sara-Labs-Sp-z-o-o/sarasec-quality-workbench/actions/workflows/ci.yml?query=branch%3Adev)
[![Python 3.12 or newer](https://img.shields.io/badge/Python-3.12%2B-444)](pyproject.toml)
[![MIT License](https://img.shields.io/badge/License-MIT-444)](LICENSE)

SaraSec runs quality and security checks on AI-assisted code. Use the CLI locally or in CI to compare changes with a baseline, apply policy, and export the findings. Use the TUI to configure checks and run them on demand.

**[View the live demo](https://improved-spork-8l1gej4.pages.github.io/)** · [Run the demo locally](docs/DEMO.md)

![Findings list showing high new, medium regressed, and low existing findings after a failed policy evaluation](docs/assets/screenshots/04-findings.png)

## Get started with the portable app

When a preview archive is made available to you, download the Windows x64 ZIP or Linux x64 `.tar.gz` and extract the entire archive to a writable folder. The archive includes Python and a synthetic offline demo; no source setup is needed.

- **Windows:** run `sarasec.cmd` from the extracted folder. AppContainer checks require a local NTFS folder.
- **Linux:** run `./sarasec` from the extracted folder on a glibc-based distribution. Local checks require Bubblewrap and working unprivileged user namespaces.

Follow the [portable app guide](docs/INSTALL_APP.md) to run the bundled demo and export a report. It also appears as `README.md` inside the archive. For Windows checkout staging and hard-link recovery, see [Windows scanning](docs/WINDOWS_SCANS.md#troubleshoot-linked-checkouts).

## Run from source

For development or CI, install Python 3.12+ and [uv](https://docs.astral.sh/uv/). Local checks also need a supported sandbox; on Linux, install Bubblewrap and enable unprivileged user namespaces. Run from the repository root:

```bash
uv sync --locked
uv run --locked sarasec plugins bundle add
uv run --locked sarasec run \
  --manifest examples/targets/artifact-demo/sarasec.yaml \
  --repo examples/targets/artifact-demo --profile standard
```

The offline example reads saved JUnit and LCOV reports. It produces one failing test and two coverage findings in audit mode. An unavailable check or missing required evidence is marked incomplete. See the [source demo walkthrough](docs/DEFAULT_BUNDLE.md#try-the-offline-artifact-demo) for exporting results.

## In CI

Run SaraSec against the pull request with a baseline and the policy from the base revision. It reports new or regressed findings and returns an exit code your pipeline can enforce. [Example workflow](examples/ci/github-actions.yml) · [CI and baseline guide](docs/CI_AND_BASELINES.md)

## Documentation

- [Bundled checks](docs/DEFAULT_BUNDLE.md), [single-check diagnostics](docs/ISOLATED_CHECKS.md), and [Windows support](docs/WINDOWS_SCANS.md)
- [Terminal interface](docs/TUI_USER_GUIDE.md) and [architecture](docs/ARCHITECTURE.md)
- [Documentation index](docs/README.md) and [contributing](CONTRIBUTING.md)

<details>
<summary>TUI screenshots from the synthetic demo</summary>

![Modules table showing off, audit and gate settings and their sources](docs/assets/screenshots/02-modules.png)

![SaraSec terminal dashboard with the demo target and standard profile selected](docs/assets/screenshots/01-targets.png)

![Scan plan showing network denied and the modes, decisions and adapter availability for the listed checks](docs/assets/screenshots/03-run.png)

![Synthetic finding detail with a file and line, evidence excerpt and remediation guidance](docs/assets/screenshots/05-finding-detail.png)

</details>

## Contributors

- **Victor** — project ideation, product direction, frontend and UX, and code review.
- **Francis** — backend design and implementation, and code writing.

A Sara Labs project released under the [MIT License](LICENSE).
