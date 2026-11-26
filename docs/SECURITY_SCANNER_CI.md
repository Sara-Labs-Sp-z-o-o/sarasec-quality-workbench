# Real security-scanner CI

The workbench's [CI workflow](../.github/workflows/ci.yml) includes the separate **`real security scanners (Linux)`** job on Ubuntu 24.04 x86-64 and Python 3.12. It installs bubblewrap and pinned scanners, then runs:

```bash
uv run pytest --require-security-scanners -m security_integration
```

The option checks that all three executables are on `PATH` and that the real OS sandbox probe succeeds before collection. Any skipped selected test, fixture or module makes the job fail. Installation errors and checksum/version mismatches also fail the job. The stable check name can be required in branch protection.

The job runs all six existing real-tool tests: TruffleHog's synthetic token and report redaction; Semgrep's positive/negative adapter fixtures and `--test` rule annotations; both Trivy Dockerfile/Kubernetes/Terraform and incomplete-coverage scenarios; and the combined sandboxed security CLI run. Real scanner adapter runs use the OS sandbox. Confinement tests also exercise read-only targets, workspace-only writes, denied direct TCP and Unix sockets, offline plugins, and cleanup of a detached descendant after timeout. Only synthetic fixtures are scanned; external secret verification and scanner database/rule updates are disabled by the bundled adapters.

Semgrep's adapter selects Eio's portable POSIX backend (`EIO_BACKEND=posix`). The default Linux backend in the pinned Semgrep release fails at `io_uring_queue_init` inside the sandbox. Selecting the [supported POSIX backend](https://github.com/ocaml-multicore/eio/blob/07069de0954fd2d991d7b2f6ea555f28c7abc2d4/lib_main/eio_main.ml) keeps the existing `io_uring` and Unix-socket restrictions in force. The real Linux adapter and CLI tests exercise this compatibility setting.

## Verified pins

| Scanner | Version | Installation and integrity |
|---|---|---|
| Trivy | 0.76.2 | Official [Linux x86-64 release](https://github.com/aquasecurity/trivy/releases/tag/v0.76.2), archive SHA-256 pinned in the installer. |
| TruffleHog | 3.99.8 | Official [Linux amd64 release](https://github.com/trufflesecurity/trufflehog/releases/tag/v3.99.8), archive SHA-256 pinned in the installer. |
| Semgrep CE | 1.185.0 | Official [PyPI package](https://pypi.org/project/semgrep/1.185.0/), isolated Python 3.12 environment, exact transitive pins and hashes in [semgrep.txt](../.github/scanners/semgrep.txt). Only wheels are accepted; every installed artifact must match a recorded hash. |

[install.sh](../.github/scanners/install.sh) verifies both binary archives before extraction, installs only the named binaries, and checks each executable's version. The Semgrep environment is separate from the workbench's `uv.lock`. The new job pins its GitHub Actions to commit SHAs and uses a read-only token without persisted checkout credentials.

To reproduce on an Ubuntu 24.04 x86-64 host with `uv` 0.11.0 and Python 3.12, install bubblewrap and permit unprivileged user namespaces (including the host's AppArmor policy). Then, from the checkout:

```bash
bash .github/scanners/install.sh /tmp/sarasec-security-scanners
uv sync --locked
PATH="/tmp/sarasec-security-scanners/bin:$PATH" uv run pytest --require-security-scanners -m security_integration
```

## Updating versions

1. Review the upstream release and select an exact version. For Trivy/TruffleHog, download the archive and publisher checksum list from that release, verify they agree with the release's artifact digest, and update the URL, literal SHA-256 and expected version in `install.sh`. The CI installer uses the reviewed literal hash rather than fetching a mutable checksum list at runtime.
2. For Semgrep, update `semgrep.in` and the expected version in `install.sh`, then regenerate the complete hash lock against public PyPI:

   ```bash
   uv pip compile .github/scanners/semgrep.in --upgrade --python-version 3.12 --python-platform x86_64-manylinux_2_39 --generate-hashes --only-binary :all: --index-url https://pypi.org/simple --output-file .github/scanners/semgrep.txt
   ```

3. Review transitive version changes, update the table above and rerun the strict job. Keep failures visible if output or sandbox behavior changes; adjust adapters and synthetic fixtures in the same reviewed PR when needed.

## Other jobs and intentional exclusions

The existing Linux/Windows, Python 3.12/3.14 matrix continues to run the full synthetic and regression suite. Ordinary local runs may skip real tools that are absent; this dedicated job cannot. The Windows matrix exercises native AppContainer confinement and runs the pinned TruffleHog and Trivy binaries against synthetic fixtures. See the [Windows guide](WINDOWS_SCANS.md) for the supported offline checks. macOS-specific confinement tests are exercised on macOS, not selected for this Linux job. The Linux detached-process test is intentionally skipped on macOS. Nuclei, Promptfoo and Schemathesis remain covered by the existing Linux matrix. OSV is imported from report fixtures; the workbench does not execute OSV-Scanner directly.
