# Contributing to SaraSec

> This project is in early development. Only commands listed as available in the README are implemented; document a command as working only after it has tests.

Local checks, as run in CI:

```bash
uv sync
uv run ruff check . && uv run ruff format --check .
uv run mypy && uv run mypy --platform win32
uv run pytest
```

CI also runs on Windows. The extra `mypy --platform win32` run catches POSIX-only calls (`os.killpg`, `resource`, `signal.SIGKILL`) before CI does; guard them with a literal `sys.platform == "win32"` check, which mypy understands.

SaraSec favors evidence-backed, small, comprehensible changes over broad security theater. A PR should improve verification correctness, operator clarity or a documented safety boundary.

## Contribution expectations

1. Open a focused issue or describe the observed gap, expected behavior and relevant scanner/configuration version.
2. Keep scanner adapters replaceable and use the shared configuration, findings, runner and policy contracts. Do not add an independent verdict engine in the TUI.
3. Include deterministic tests with synthetic fixtures for new rule parsing, error states, baseline matching and output redaction.
4. Add specific tests for missing scanners, nonzero exits, malformed results, timeouts, cancellations and false-pass cases.
5. Never include real project secrets, user data or private security findings in examples, documentation or screenshots.
6. Update CLI help, terminal Help, README and genuine screenshot assets when an operator workflow changes.
7. Include changes to the affected contracts, documented migration behavior and examples when modifying configuration or findings schemas.

## Branches and merging

- `main` holds stable releases only. `dev` is the integration branch and the default.
- Work happens on short-lived branches off `dev`, named `feat/<topic>`, `fix/<topic>` or `docs/<topic>`, and lands through a pull request into `dev`.
- Pull requests are merged with a **merge commit**. Squash and rebase merges are not used, so the branch history is preserved.
- Releases are a pull request from `dev` into `main`, merged with a merge commit and tagged.
- Do not push directly to `main` or `dev`.

## Commit messages

Commits on a branch use [Conventional Commits](https://www.conventionalcommits.org/) because they stay in the history:

```text
<type>(<optional scope>): <imperative summary>
```

- Types: `feat`, `fix`, `test`, `docs`, `refactor`, `perf`, `build`, `ci`, `chore`.
- Subject up to about 72 characters, imperative mood, lowercase after the colon, no trailing period.
- Use the body to explain why when it is not obvious, and what was verified.
- Keep each commit focused and passing. Do not mix refactors with behavior changes.
- No attribution or sign-off boilerplate lines.

Pull request titles name the work package from the implementation plan, for example `E-BPR03: ingest CI artifacts and add Ruff and mypy adapters`. GitHub uses this for the merge commit subject (`Merge pull request ... from ...`), so write the PR title and description as the record of the change. Describe what changed, how it was verified, and any limitation or follow-up.

## Definition of done

A change is complete when its behavior can be reproduced from a safe fixture, its failure modes remain visible and accurately classified, it does not write to the target repository, and its README/documentation statements match actual working functionality.

## Test gaps

Behavior that is implemented but not yet covered by an automated test. Remove an item in the PR that adds its test, and add an item when a PR knowingly ships without one.

- Windows process-tree termination (`taskkill /F /T`) on timeout, cancellation and output cap. CI only type-checks this path.
- POSIX resource limits (`RLIMIT_CPU`, `RLIMIT_FSIZE`) in the child process.
- `max_parallel_checks` is not honored yet; modules run sequentially, so there is no concurrency test.
- Exit code `1` (policy failure) arrives with the policy engine and needs end-to-end CLI tests then.
- Redaction patterns are tested against synthetic secrets only; add cases when a new token format is found.

## Vulnerabilities

Do not submit exploitable details, credentials or private target data through a public issue. Use the repository's private vulnerability reporting feature if it is enabled, or coordinate privately with the maintainer before disclosure. The repository should explicitly configure a maintainer-approved reporting channel before its first public release.
