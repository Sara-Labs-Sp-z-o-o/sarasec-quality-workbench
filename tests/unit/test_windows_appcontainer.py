"""Native boundary smoke test. Only disposable files and loopback sockets are used."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path

import pytest

from sarasec.core.winappcontainer import disposable_profile
from sarasec.core.winjob import JobObject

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


def _run(sid: int, argv: list[str], cwd: Path, workspace: Path) -> tuple[int, str, str]:
    env = {
        "SystemRoot": os.environ["SystemRoot"],
        # CreateProcessW needs this entry to redirect the child's local app data.
        "LOCALAPPDATA": os.environ["LOCALAPPDATA"],
        "PATH": str(Path(argv[0]).parent),
        "HOME": str(workspace),
        "TEMP": str(workspace),
        "TMP": str(workspace),
        "USERPROFILE": str(workspace),
    }
    with ExitStack() as stack:
        job = JobObject()
        stack.callback(job.close)
        child = job.start(argv, cwd, env, stack, appcontainer_sid=sid)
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


def test_appcontainer_enforces_read_only_inputs_and_offline_execution(tmp_path: Path) -> None:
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
            ],
            checkout,
            profile.workspace,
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
