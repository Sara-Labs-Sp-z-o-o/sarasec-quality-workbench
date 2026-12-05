# Scanning from a Windows workstation

Native Windows supports the default bundle's offline Ruff, mypy, complexity,
duplication, architecture, and test integrity checks. It also supports the
TypeScript, ESLint, JUnit, coverage, and performance-budget report readers.
The TruffleHog secret scan and Trivy configuration scan also run offline.
The `assist.llm_review` check reads saved Ollama advice receipts as advisory
findings inside AppContainer.
The `security.dependencies` check reads saved OSV-Scanner reports offline.
The advisory `signals.posthog` check reads saved, sanitized snapshots offline.
Use an x64 Windows installation with NTFS and standalone CPython (3.12–3.14).
Ruff needs `ruff.exe` on the trusted search path. The secret scan needs
`trufflehog.exe` (3.x) on that path and disables credential verification and
update checks. The configuration scan needs `trivy.exe` (0.x). It uses embedded
checks for Dockerfiles, Kubernetes manifests, and Terraform. Windows Server 2025 is
covered in CI with Python 3.12 and 3.14. Setup requires Windows AppContainer
support. The target must resolve to a local fixed drive and its staged tree
must contain ordinary files and directories. Nested links, junctions and
hard-linked files are refused.

Register the default bundle and select a profile with the supported checks.
The runner copies the checkout, the verified plugin, Python and any required
scanner executable into read-only staging. The AppContainer has private scratch
space and the read-only `registryRead` capability. It has no network capabilities.
Ruff reports incomplete when it finds a candidate configuration in a checkout
ancestor or user configuration directory. The runner ignores an ancestor
`pyproject.toml` when it can verify that the file has neither Ruff settings nor
a `requires-python` value that could set Ruff's target Python version. Keep
Ruff's configuration inside the checkout.

Windows mypy stages mypy and its runtime dependencies from the Python
environment that runs SaraSec. Install mypy in that environment and keep it
outside the checkout being scanned. CI uses the
version pinned in the development lock. The checkout's configuration is used
and the type cache lives in the private AppContainer workspace. Candidate
configuration outside the checkout makes the check incomplete. This applies
to checkout settings that select a Python executable or load mypy plugins as
well. The staged check analyzes source and local stubs. It does not use the
host's installed third-party packages for import resolution. Reported missing
dependency types make the check incomplete. The check also reports incomplete
when the runner detects import suppression in configuration or in files
selected or followed by mypy, or when it cannot verify which files mypy analyzed.

## Troubleshoot linked checkouts

If staging reports a hard-linked file, use a checkout with ordinary file
copies. Choose the recovery step for the directory in the error.

- `.venv` — recreate the environment with `uv sync --link-mode copy` or set
  `UV_LINK_MODE=copy` before recreating it. [uv link mode](https://docs.astral.sh/uv/reference/settings/#link-mode)
- `node_modules` — set `packageImportMethod: copy` in `pnpm-workspace.yaml`
  before a fresh install. pnpm can still create directory links. If your checks
  can run without installed dependencies, use a separate scan checkout without
  `node_modules`. [pnpm package import method](https://pnpm.io/settings/node-modules#packageimportmethod)
- `.git` — use `git clone --no-hardlinks SOURCE CHECKOUT` for a fresh local
  clone. [git clone options](https://git-scm.com/docs/git-clone#Documentation/git-clone.txt---no-hardlinks)

Check-level `exclude` settings take effect during analysis, after staging
has copied the checkout. If verification reports a junction inside the target,
prepare a scan checkout with ordinary directories.

## Scoped service health checks

The first-party `org.sarasec.security/service_health` check can use an explicit
network grant on Windows. It makes one `GET /health` request to the HTTP(S)
origin of a service you operate and records its status as advisory evidence.
The broker enforces the manifest's allowed host, environment, and budgets. A
successful check records one completed health request. The AppContainer makes
the request through inherited pipes while the host handles upstream HTTPS
verification. The plugin stays off until selected in a profile with a grant.
The TUI previews the exact endpoint and grant for a local run. Choose
**Run GET /health** to confirm the request. The CLI also supports manual and
scheduled contexts.

Add the check to a profile by its full ID. Set `plugin_checks` mode to
`advisory`, `settings.base_url` to the origin, and `settings.environment` to
the matching declared environment. Set `execution.network` to `allowed` and
include that environment and the endpoint's host and port in `network_tests`.
The CLI plan shows the exact request and the grant before the check runs.

Other network checks and third-party plugins require a supported POSIX sandbox.
On Windows you can use an Ubuntu 24.04 Linux VM with unprivileged user namespaces
and bubblewrap available.

Install Git and bubblewrap using the distribution's packages. Install Python
3.12 or newer and uv as described in the [project quick start](../README.md#getting-started).
Keep both the workbench and target checkouts on the guest's Linux filesystem.
Run the following from the workbench checkout in the guest.

```bash
sudo apt-get update
sudo apt-get install -y bubblewrap
uv sync --locked
uv run python -c 'from sarasec.core.executor import sandbox_available; raise SystemExit(0 if sandbox_available() else "Sandbox unavailable. Check bubblewrap and user namespace support.")'
uv run pytest -q tests/unit/test_executor.py \
  -k 'target_is_read_only or direct_connections_are_blocked or host_unix_sockets'
```

Proceed if the probe succeeds and all three tests pass. If it fails on Ubuntu
24.04, check whether AppArmor permits bubblewrap to create unprivileged user
namespaces. See the [Linux scanner CI prerequisites](SECURITY_SCANNER_CI.md#verified-pins).
Use this disposable Ruff scan to verify the setup.

```bash
scan_demo=$(mktemp -d)
mkdir "$scan_demo/target"
printf 'import os\n' > "$scan_demo/target/app.py"
cat > "$scan_demo/sarasec.yaml" <<'YAML'
schema_version: 1
target:
  id: windows-scan-demo
  repository: example-org/windows-scan-demo
  languages: [python]
profiles:
  smoke: [quality.ruff]
YAML
SARASEC_HOME="$scan_demo/state" uv run sarasec plugins bundle add
SARASEC_HOME="$scan_demo/state" uv run sarasec run \
  --manifest "$scan_demo/sarasec.yaml" --repo "$scan_demo/target" --profile smoke
```

The demo should report one Ruff finding. Install any additional Linux binaries
required by your real scan profile. See the [default bundle guide](DEFAULT_BUNDLE.md).

If evaluating WSL, use a dedicated WSL 2 distro and a guest-local checkout.
Disable Windows process interoperability and Windows drive automounting for that
distro, then restart it. Verify that Windows drives and shared host folders are
absent from the guest mounts, including mounts configured manually or in
`/etc/fstab`. Verify that Windows process interoperability is off. Run the same probe
and tests before attempting a scan. WSL is not in the project's CI matrix.
See Microsoft's [WSL installation guide](https://learn.microsoft.com/en-us/windows/wsl/install)
and [per-distro configuration reference](https://learn.microsoft.com/en-us/windows/wsl/wsl-config).

Native Windows execution is tracked in [issue #39](https://github.com/Sara-Labs-Sp-z-o-o/sarasec-quality-workbench/issues/39).
The supported checks and prerequisites above define the native Windows scope.

The workbench resolves the input path used as a checkout or plugin package root.
An NTFS junction supplied as the root selects its destination directory for
verification. Checkout verification refuses junctions it encounters and skips
the existing root tool caches (`.ruff_cache`, `.mypy_cache` and `.pytest_cache`).
Plugin hashing and copying refuse junctions they encounter inside the package.

## Native boundary development

Windows CI exercises a disposable less privileged AppContainer with an empty
capability list and the existing process job. The fixture stages a small Win32 probe and
Ruff with read and execute access, gives them a read-only target, and uses
the AppContainer profile as private scratch space. It checks target writes,
access to an unrelated file, and direct access to a live loopback listener.
It also runs Ruff against the synthetic target. No ACLs on installed tools or
real checkouts are changed. To run it locally, use an x64 MSVC developer prompt
to compile `tests/fixtures/windows_appcontainer_probe.c` with `cl /MT` and link
`advapi32.lib ws2_32.lib`. Set `SARASEC_WINDOWS_PROBE` to the resulting executable's
absolute path and run `uv run pytest -q tests/unit/test_windows_appcontainer.py`.

Windows CI also runs the bundled Ruff check through the normal runner with the
read-only `registryRead` capability. The same native boundary probe checks the
token and repeats the filesystem and loopback tests with that capability.
Native CI also holds a handle to a live detached descendant and checks that
the job reaps it after normal exit, timeout, cancellation, and output overflow.
The broker transport test passes requests over two dedicated inherited pipe
handles. It checks that the host broker accepts only the granted synthetic
endpoint while AppContainer still denies direct TCP access. The probe's stdout
stays separate from the exchange. [Win32 handle inheritance](https://learn.microsoft.com/en-us/windows/win32/procthread/inheritance)
[Microsoft AppContainer API](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer)
