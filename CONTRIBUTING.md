# Contributing to SaraSec

> This project is in early development. Only commands listed as available in the README are implemented; document a command as working only after it has tests.

Local checks, as run in CI:

```bash
uv sync
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest
```

SaraSec favors evidence-backed, small, comprehensible changes over broad security theater. A PR should improve verification correctness, operator clarity or a documented safety boundary.

## Branch and review workflow

- `dev` is the integration branch for ongoing work. Start a short-lived feature or fix branch from an up-to-date `dev` and open a pull request back into `dev`.
- Before merging, request a review, address feedback, and ensure the required CI checks pass. A reviewer should inspect behavior and failure cases as well as the automated results. Do not merge your own unreviewed change.
- `main` is reserved for complete, stable versions. Promote `dev` to `main` through a reviewed pull request when the team agrees the version is ready; use version tags and releases to mark published milestones.
- Configure branch protection in GitHub to enforce the agreed reviews and checks. This document describes the policy; it does not configure GitHub settings.

## Contribution expectations

1. Open a focused issue or describe the observed gap, expected behavior and relevant scanner/configuration version.
2. Keep scanner adapters replaceable and use the shared configuration, findings, runner and policy contracts. Do not add an independent verdict engine in the TUI.
3. Include deterministic tests with synthetic fixtures for new rule parsing, error states, baseline matching and output redaction.
4. Add specific tests for missing scanners, nonzero exits, malformed results, timeouts, cancellations and false-pass cases.
5. Never include real project secrets, user data or private security findings in examples, documentation or screenshots.
6. Update CLI help, terminal Help, README and genuine screenshot assets when an operator workflow changes.
7. Include changes to the affected contracts, documented migration behavior and examples when modifying configuration or findings schemas.

## Definition of done

A change is complete when its behavior can be reproduced from a safe fixture, its failure modes remain visible and accurately classified, it does not write to the target repository, and its README/documentation statements match actual working functionality.

## Known limitations and test gaps

Behavior that is implemented but not fully covered by automated tests, and safety boundaries that are not yet preventive. Remove an item in the PR that closes it, and add one when a PR knowingly ships without it.

- Read-only enforcement is detective, not preventive. The runner verifies the target (contents, `.git`, dependency-tree metadata) before and after each module and reports `error` on any change, but a scanner can still write during the run. A write-blocking sandbox or a run against a disposable copy is not implemented.
- Offline execution uses `sandbox-exec` on macOS and an unprivileged network namespace on Linux. Where neither works (Windows today, or Linux with unprivileged namespaces disabled) commands that do not declare `network=True` are refused. The Linux path is skipped in CI when the runner does not allow it.
- Windows process-tree cleanup uses a job object attached right after the process starts. A descendant spawned in that gap would not be tracked. Only CI exercises the Windows path.
- POSIX resource limits (`RLIMIT_CPU`, `RLIMIT_FSIZE`) in the child have no test.
- `max_parallel_checks` is not honored yet; modules run sequentially, so there is no concurrency test.
- Gate policy is not evaluated: a gate-mode module with findings makes the run `incomplete`. Exit code `1` and `policy_failed` arrive with the policy engine and need end-to-end CLI tests then.
- Redaction patterns are tested against synthetic secrets only; add cases when a new token format is found.

## Vulnerabilities

Do not submit exploitable details, credentials or private target data through a public issue. Use the repository's private vulnerability reporting feature if it is enabled, or coordinate privately with the maintainer before disclosure. The repository should explicitly configure a maintainer-approved reporting channel before its first public release.
