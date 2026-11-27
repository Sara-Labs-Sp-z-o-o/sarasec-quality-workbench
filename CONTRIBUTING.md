# Contributing to SaraSec

> This project is in early development. Only commands listed as available in the README are implemented; document a command as working only after it has tests.

Local checks, as run in CI:

```bash
uv sync
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest
```

CI runs ruff, mypy and pytest on Linux and Windows. Optionally, `uv run mypy --platform win32` type-checks the Windows code paths from any machine and catches POSIX-only calls (`os.killpg`, `resource`, `signal.SIGKILL`) before CI does. Guard such calls with a literal `sys.platform == "win32"` check, which mypy understands.

The separate Linux [real security-scanner job](docs/SECURITY_SCANNER_CI.md) requires pinned, integrity-verified Trivy, Semgrep and TruffleHog plus a working OS sandbox. Its selected real-tool and confinement tests must run without skips. Follow that guide when updating scanner versions or reproducing the job locally.

### Targeted CI pilot

The `ci:targeted` label opts into targeted CI. Setting the repository variable `SARASEC_TARGETED_CI_DEFAULT` to `true` also enables lane selection on unlabeled pull requests. The `ci:full` label takes precedence. Pushes to `dev` or `main` and manual runs of the `CI` workflow always use the full suite. A newer run cancels earlier runs for the same PR.

- The docs lane accepts `CONTRIBUTING.md`, `specifications/external/frontend.md`, and Markdown under `docs/`. CI checks for conflict markers and whitespace errors while allowing Markdown hard line breaks. It also checks that the packaging README is a regular UTF-8 file.
- The TUI lane accepts those docs paths, `README.md`, PNG or SVG files under `docs/assets/screenshots/`, Python under `src/sarasec/tui/`, `examples/demo_tui_findings.py`, and the six explicit TUI test files listed in `.github/scripts/ci_lanes.py`. It includes the docs checks, Ruff and mypy. It runs the TUI, screenshot gallery, and CLI smoke tests on Ubuntu and Windows with Python 3.12.
- Other paths select full CI. CI uses the diff between the tested PR merge commit and its verified base parent. Deletions, moves, file type changes, nonregular files, and unavailable or incomplete diffs select full CI.

The `CI / required` result verifies the selected lane's job conclusions. Configure GitHub's branch rules to require the aggregate job before setting the rollout variable. Remove the variable to return to label opt-in. Pytest reports the ten slowest tests in each suite.

The [module editor pilot run](https://github.com/Sara-Labs-Sp-z-o-o/sarasec-quality-workbench/actions/runs/46034116565) passed the Linux and Windows TUI jobs and the aggregate check. Using GitHub job timestamps for both runs, the [full CI run cited in #90](https://github.com/Sara-Labs-Sp-z-o-o/sarasec-quality-workbench/actions/runs/45707452597) took 9m 47s elapsed and 36m 53s summed runner time. The pilot took 2m 30s elapsed and 4m 55s summed. These are single-run observations before billing multipliers. Elapsed time spans the first job start to the last job finish and excludes the initial queue.

Each targeted TUI test job has a 10-minute limit. The log names each test as it starts and asks pytest for a traceback after 90 seconds in one test. A timed-out job fails the aggregate check.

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
6. Follow the [terminal UI design guide](docs/TUI_DESIGN.md) for screen changes. Review the changed flows at normal and compact terminal sizes. Update CLI help, terminal Help, README and genuine screenshot assets when an operator workflow changes.
7. Include changes to the affected contracts, documented migration behavior and examples when modifying configuration or findings schemas.
8. For plugin contracts or adapters, follow the [plugin standard](docs/PLUGIN_STANDARD.md), including versioning, isolation and conformance fixtures. When a descriptor model changes, regenerate `src/sarasec/plugins/schema/plugin-descriptor.v1.json` (`uv run sarasec plugins schema`) and update the conformance cases in the same change. Do not describe planned plugin behaviour as implemented. When you change a bundled package under `src/sarasec/bundle/`, review the change and regenerate its digest lock with `uv run python -m sarasec.bundle --write` in the same commit; a test fails otherwise. Each bundled package is self-contained, so the shared `_bundle.py` helper is copied into each one; change the copies together (a test fails if they differ). A change to the SAST rule pack needs a positive and a negative fixture in `tests/fixtures/sast`, and `semgrep --test` (run by the suite when Semgrep is installed) must pass.

## Branches and merging

- `main` holds stable releases only. `dev` is the integration branch and the default.
- Work happens on short-lived branches off `dev`, named `feat/<topic>`, `fix/<topic>` or `docs/<topic>`, and lands through a pull request into `dev`.
- Pull requests are merged with a **merge commit**. Squash and rebase merges are not used, so the branch history is preserved.
- Releases are a pull request from `dev` into `main`, merged with a merge commit and tagged.
- Do not push directly to `main` or `dev`.
- Checks must pass on the final state of the pull request. Intermediate commits are not required to pass individually.

## Commit messages

Commits on a branch use [Conventional Commits](https://www.conventionalcommits.org/) because they stay in the history:

```text
<type>(<optional scope>): <imperative summary>
```

- Types: `feat`, `fix`, `test`, `docs`, `refactor`, `perf`, `build`, `ci`, `chore`.
- Subject up to about 72 characters, imperative mood, lowercase after the colon, no trailing period.
- Use the body to explain why when it is not obvious, and what was verified.
- Keep each commit focused. Do not mix refactors with behavior changes.
- Attribution and sign-off lines (for example `Signed-off-by` or `Co-authored-by`) are allowed.

Pull request titles name the work package from the implementation plan, for example `E-BPR03: ingest CI artifacts and add Ruff and mypy adapters`. The PR title can become part of the merge message, but the exact subject depends on the repository's GitHub merge settings and on whoever merges, so write the PR title and description as the record of the change. Describe what changed, how it was verified, and any limitation or follow-up.

## Issues, labels and releases

- Use an issue for a meaningful bug, feature or follow-up. Describe the problem, expected outcome and concise acceptance criteria; use synthetic examples and follow the vulnerability-reporting guidance below.
- Link related issues in PR descriptions. Use `Closes #123` when the PR fully resolves an issue; merging into the default branch closes the linked issue. For partial work, link the issue without a closing keyword.
- Apply a small number of relevant area and type labels to issues and PRs: `frontend`, `backend`, `security`, `bug`, `enhancement` and `documentation`. Add a priority label only when it helps the team decide what to work on next.
- Use Git tags and GitHub releases for agreed milestones or releases, not individual PRs. Release notes should summarize the actual changes and known limitations; use genuine screenshots when they help demonstrate implemented functionality.

## Definition of done

A change is complete when its behavior can be reproduced from a safe fixture, its failure modes remain visible and accurately classified, it does not write to the target repository, and its README/documentation statements match actual working functionality.

## Known limitations and test gaps

Behavior that is implemented but not fully covered by automated tests, and safety boundaries that are not yet preventive. Remove an item in the PR that closes it, and add one when a PR knowingly ships without it.

- Read-only enforcement is layered. Commands run in an OS sandbox that blocks file writes outside a private workspace (`sandbox-exec` on macOS, bubblewrap on Linux) and, unless `network=True`, all network access. Commands are refused where no sandbox works: checks outside the supported bundle subset on Windows, and Linux without bubblewrap or with unprivileged namespaces disabled. As defense in depth the runner also verifies the target (contents, `.git`, dependency trees, symlink targets) before and after each module and reports `error` on any change. Adapters that need a tool cache must point it at the workspace, because writes into the target are denied. Linux commands run in a private PID namespace, so a timeout or cancellation also ends detached descendants. With or without network access, they run under a seccomp filter that denies `socket(AF_UNIX)` and `io_uring_setup`, so they cannot reach host services over pathname Unix sockets; Linux on a CPU other than x86-64 or arm64 is refused. On macOS the profile also denies Apple Events, LaunchServices and host Unix sockets other than the DNS resolver, but a descendant that detaches into its own session can outlive a killed command (it still cannot write to the target). The Linux sandbox tests are skipped on hosts without a working bubblewrap.
- Windows process-tree cleanup assigns commands to a kill-on-close job as part of process creation. Windows CI exercises failed setup, abrupt launcher exit, and descendant cleanup. The supported bundled checks use a less privileged AppContainer with read-only staged inputs and no network capabilities. The bundled service health check can use an explicit grant through the host broker.
- After a command's leader exits, its process group is signalled only while the leader is still unreaped, so a recycled PID can never be hit: Linux uses `waitid(WNOWAIT)` and macOS a kqueue `NOTE_EXIT` event. On other POSIX platforms the leader has to be reaped to notice the exit, so leftover group members are not killed after a normal exit there. If the macOS watcher cannot be created or breaks mid-run (for example `EMFILE`), the group is killed while the leader is still unreaped and the command is reported as `failed_to_start`. The kqueue failure paths are covered by tests that inject the failure; the real macOS watcher is not exercised in CI.
- POSIX resource limits (`RLIMIT_CPU`, `RLIMIT_FSIZE`) in the child have no test.
- The end-to-end plugin contract suite (`tests/contract/test_plugin_integration.py`) uses independent fixtures on POSIX. Its offline scenario requires a working OS sandbox. Windows CI exercises the supported bundled checks in its separate AppContainer suite. A new first-party or example plugin should be added as a subject in `tests/contract/subjects.py` so it runs through the same scenarios.
- `max_parallel_checks` is not honored yet; modules run sequentially, so there is no concurrency test.
- Policy uses the report a CI job produced as its baseline: its integrity is verified, its producer is not authenticated. Policy does not yet consume branch coverage, changed-line coverage or flaky history, and no GitHub check runs or annotations are published. See [CI, baselines and policy](docs/CI_AND_BASELINES.md#known-limitations).
- Redaction patterns are tested against synthetic secrets only; add cases when a new token format is found.
- The default quality bundle reads CI reports for TypeScript, ESLint, tests and coverage but never runs those tools, and cannot tell a stale report from a fresh one. Windows stages Ruff and mypy before running them inside AppContainer. Windows mypy reads staged sources and stubs, so unresolved dependency types can make the check incomplete. Details are in the [bundle guide](docs/DEFAULT_BUNDLE.md#known-limitations).

## Vulnerabilities

Do not submit exploitable details, credentials or private target data through a public issue. Use the repository's private vulnerability reporting feature if it is enabled, or coordinate privately with the maintainer before disclosure. The repository should explicitly configure a maintainer-approved reporting channel before its first public release.
