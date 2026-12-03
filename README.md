# SaraSec Quality Workbench

[![CI on dev](https://github.com/Sara-Labs-Sp-z-o-o/sarasec-quality-workbench/actions/workflows/ci.yml/badge.svg?branch=dev&event=push)](https://github.com/Sara-Labs-Sp-z-o-o/sarasec-quality-workbench/actions/workflows/ci.yml?query=branch%3Adev)
[![Python 3.12 or newer](https://img.shields.io/badge/Python-3.12%2B-444)](pyproject.toml)
[![MIT License](https://img.shields.io/badge/License-MIT-444)](LICENSE)

SaraSec runs quality and security checks on AI-assisted code. Use the CLI locally or in CI to compare changes with a baseline, apply policy, and export the findings. Use the TUI to configure checks and run them on demand.

**[View the demo](docs/PORTFOLIO_DEMO.md)** to see CLI output and the GitHub Actions policy gate on synthetic data.

## Getting started

From the repository root, use Python 3.12+, [uv](https://docs.astral.sh/uv/), and a [supported sandbox](docs/DEFAULT_BUNDLE.md#try-the-offline-artifact-demo). On Linux, install bubblewrap.

```bash
uv sync --locked
uv run --locked sarasec plugins bundle add
uv run --locked sarasec run \
  --manifest examples/targets/artifact-demo/sarasec.yaml \
  --repo examples/targets/artifact-demo --profile standard
```

The example reads saved JUnit and LCOV reports. Findings appear in the report. An unavailable check or missing required evidence is marked incomplete.

## In CI

Run SaraSec against the pull request with a baseline and the policy from the base revision. It reports new or regressed findings and returns an exit code your pipeline can enforce. [Example workflow](examples/ci/github-actions.yml) · [CI and baseline guide](docs/CI_AND_BASELINES.md)

## Documentation

- [Bundled checks](docs/DEFAULT_BUNDLE.md) and [Windows support](docs/WINDOWS_SCANS.md)
- [Terminal interface](docs/TUI_USER_GUIDE.md) and [architecture](docs/ARCHITECTURE.md)
- [Documentation index](docs/README.md) and [contributing](CONTRIBUTING.md)

<details>
<summary>TUI screenshots from the synthetic demo</summary>

![Modules table showing off, audit and gate settings and their sources](docs/assets/screenshots/02-modules.png)

![SaraSec terminal dashboard with the demo target and standard profile selected](docs/assets/screenshots/01-targets.png)

![Scan plan showing network denied and the modes, decisions and adapter availability for the listed checks](docs/assets/screenshots/03-run.png)

![Findings list showing high new, medium regressed, and low existing findings after a failed policy evaluation](docs/assets/screenshots/04-findings.png)

![Synthetic finding detail with a file and line, evidence excerpt and remediation guidance](docs/assets/screenshots/05-finding-detail.png)

</details>

## Contributors

- **Victor** — project ideation, product direction, frontend and UX, and code review.
- **Francis** — backend design and implementation, and code writing.

A Sara Labs project released under the [MIT License](LICENSE).
