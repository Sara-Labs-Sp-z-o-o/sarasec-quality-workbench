"""Native boundary smoke test. Only disposable files and loopback sockets are used."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
from pathlib import Path

import pytest

from sarasec.bundle import load_lock
from sarasec.core.winappcontainer import _registry_read_capability, disposable_profile
from sarasec.core.winjob import JobObject
from sarasec.plugins.adapter import PROTOCOL_VERSION, PluginOutput, parse_output
from sarasec.plugins.package import copy_package
from sarasec.plugins.registry import inspect_package

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="native Windows AppContainer")


def _acl(path: Path, sid: str, rights: str) -> None:
    icacls = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
    result = subprocess.run(
        [str(icacls), str(path), "/grant", f"*{sid}:{rights}", "/T"],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@contextmanager
def _listener() -> Iterator[int]:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        yield int(listener.getsockname()[1])


def _run(
    sid: int,
    argv: list[str],
    cwd: Path,
    workspace: Path,
    plugin_env: Mapping[str, str] | None = None,
    *,
    registry_read: bool = False,
) -> tuple[int, str, str]:
    env = {
        "SystemRoot": os.environ["SystemRoot"],
        # CreateProcessW needs this entry to redirect the child's local app data.
        "LOCALAPPDATA": os.environ["LOCALAPPDATA"],
        "PATH": str(Path(argv[0]).parent),
        "HOME": str(workspace),
        "TEMP": str(workspace),
        "TMP": str(workspace),
        "USERPROFILE": str(workspace),
        **(plugin_env or {}),
    }
    with ExitStack() as stack:
        job = JobObject()
        stack.callback(job.close)
        child = job.start(argv, cwd, env, stack, appcontainer_sid=sid, _registry_read=registry_read)
        try:
            result = child.wait(timeout=15)
        finally:
            job.close()
            child.wait(timeout=5)
        # Both fixtures emit only a small fixed report.
        return (
            result,
            child.stdout.read(8192).decode("utf-8", errors="replace"),
            child.stderr.read(8192).decode("utf-8", errors="replace"),
        )


@pytest.mark.parametrize("registry_read", [False, True], ids=["no-capabilities", "registry-read"])
def test_appcontainer_enforces_read_only_inputs_and_offline_execution(
    tmp_path: Path, registry_read: bool
) -> None:
    probe_source = os.environ.get("SARASEC_WINDOWS_PROBE")
    if not probe_source:
        pytest.skip("compile the Win32 probe and set SARASEC_WINDOWS_PROBE")
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    probe = runtime / "probe.exe"
    shutil.copy2(probe_source, probe)
    ruff_source = shutil.which("ruff.exe")
    assert ruff_source, "Ruff must be available from the locked test environment"
    ruff = Path(shutil.copy2(ruff_source, runtime / "ruff.exe"))
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    target = checkout / "app.py"
    target.write_bytes(b"import os\n")
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"host")

    with disposable_profile() as profile, _listener() as port:
        control = subprocess.run(
            [str(probe), str(port)], capture_output=True, text=True, timeout=10
        )
        assert control.returncode == 0, control.stdout + control.stderr
        for folder in (runtime, checkout):
            _acl(folder, profile.sid_text, "(OI)(CI)(RX)")
        scratch = profile.workspace / "probe-output.txt"
        ruff_status, ruff_output, ruff_err = _run(
            profile.sid,
            [str(ruff), "check", "--isolated", "--no-cache", "--output-format", "json", "app.py"],
            checkout,
            profile.workspace,
        )
        expected_capabilities = []
        if registry_read:
            with _registry_read_capability() as (_, sid_text):
                expected_capabilities.append(sid_text)
        status, output, stderr = _run(
            profile.sid,
            [
                str(probe),
                str(target),
                str(checkout / "created"),
                str(outside),
                str(scratch),
                str(profile.workspace),
                str(port),
                *expected_capabilities,
            ],
            checkout,
            profile.workspace,
            registry_read=registry_read,
        )
        assert status == 0 and ruff_status == 1, (
            f"native probe exit 0x{status:08x}: {stderr}\n{output}\n"
            f"Ruff exit 0x{ruff_status:08x}: {ruff_err}\n{ruff_output}"
        )
        assert scratch.read_bytes() == b"private"
        assert [item["code"] for item in json.loads(ruff_output)] == ["F401"]

    assert not scratch.exists(), "profile deletion left the workspace file behind"
    assert target.read_bytes() == b"import os\n"
    assert not (checkout / "created").exists()
    assert outside.read_bytes() == b"host"


def test_appcontainer_runs_the_ruff_plugin_and_its_scanner(tmp_path: Path) -> None:
    # Use the real bundled script and a standalone copy of the test interpreter.
    # The AppContainer SID never gets rights to the installed environment.
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    source = Path(sys.base_prefix)
    for path in source.iterdir():
        if path.is_file() and path.suffix.lower() in (".dll", ".exe"):
            shutil.copy2(path, runtime)
    for directory in ("DLLs", "Lib"):
        if (source / directory).is_dir():
            shutil.copytree(
                source / directory,
                runtime / directory,
                ignore=shutil.ignore_patterns("site-packages", "__pycache__"),
            )
    ruff_source = shutil.which("ruff.exe")
    assert ruff_source
    shutil.copy2(ruff_source, runtime / "ruff.exe")
    package = tmp_path / "package"
    bundled = next(item for item in load_lock() if item.directory == "quality")
    copy_package(bundled.path, package)
    inspected = inspect_package(package)
    assert inspected.digest == bundled.digest
    check = next(check for check in inspected.descriptor.checks if "quality.ruff" in check.aliases)
    assert check.entrypoint is not None
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "app.py").write_bytes(b"import os\n")

    with disposable_profile() as profile:
        for folder in (runtime, package, checkout):
            _acl(folder, profile.sid_text, "(OI)(CI)(RX)")
        args = [
            str(runtime / "python.exe"),
            "-E",
            "-s",
            "-S",
            "-B",
            str(package / check.entrypoint.script),
        ]
        env = {
            "SARASEC_PROTOCOL": str(PROTOCOL_VERSION),
            "SARASEC_CHECK_ID": check.id,
            "SARASEC_CHECK_CONFIG": "{}",
        }
        status, output, stderr = _run(
            profile.sid, args, checkout, profile.workspace, env, registry_read=True
        )
        assert status == 0, f"plugin exit 0x{status:08x}: {stderr}\n{output}"
        report = parse_output(output.encode("utf-8"), check.id)
        assert isinstance(report, PluginOutput), report
        assert report.coverage.analyzed == 1
        assert [(finding.rule_id, finding.path) for finding in report.findings] == [
            ("F401", "app.py"),
        ]
