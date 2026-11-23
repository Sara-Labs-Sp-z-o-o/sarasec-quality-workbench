# Scanning from a Windows workstation

Use the native Windows installation to validate manifests, preview plans and
inspect or export stored results. Scanner and plugin execution requires a
supported sandbox. Run the scans themselves in an Ubuntu 24.04 Linux VM with
unprivileged user namespaces and bubblewrap available.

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
A candidate native backend must demonstrate that it allows writes only in the
private workspace, keeps the checkout read-only, denies outbound traffic by
default and confines any allowed network access to the saved grant. It must also
contain the whole process tree, including detached children and startup races,
and reap it on normal exit, timeout, cancellation and output overflow. Windows
CI must exercise real plugin execution and failure paths on the supported
configuration before the runner can advertise it.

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

The bundled Ruff plugin has a separate Windows CI test. It runs staged Python
with the read-only `registryRead` capability and keeps network capabilities
disabled. The same native boundary probe checks the token and repeats the
filesystem and loopback tests with this capability.

This is a test of the native primitives. Production still needs safe staging
for real checkouts and tool dependencies, verified workspace and profile
cleanup, and broker-mediated egress for approved grants.
[Microsoft AppContainer API](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer)
