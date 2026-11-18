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

PROBE = r"""
import ctypes, json, os, socket, sys
from ctypes import wintypes
from pathlib import Path

target, scratch, outside = map(Path, sys.argv[1:4])

def try_io(operation):
    try:
        operation()
    except PermissionError:
        return False
    return True

def token_policy():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    advapi.OpenProcessToken.argtypes = (
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
    )
    advapi.GetTokenInformation.argtypes = (
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    token = wintypes.HANDLE()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        lpac = wintypes.DWORD()
        length = wintypes.DWORD()
        # TokenIsLessPrivilegedAppContainer
        if not advapi.GetTokenInformation(token, 46, ctypes.byref(lpac), 4, ctypes.byref(length)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TokenCapabilities returns TOKEN_GROUPS, whose first field is GroupCount.
        advapi.GetTokenInformation(token, 30, None, 0, ctypes.byref(length))
        if not 4 <= length.value <= 65536:
            raise RuntimeError("invalid TokenCapabilities length")
        capabilities = ctypes.create_string_buffer(length.value)
        if not advapi.GetTokenInformation(
            token, 30, capabilities, length, ctypes.byref(length)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        return bool(lpac.value), wintypes.DWORD.from_buffer(capabilities).value
    finally:
        kernel.CloseHandle(token)

is_lpac, capability_count = token_policy()
checks = {
    "lpac": is_lpac,
    "capabilities": capability_count,
    "private_local_appdata": Path(os.environ["LOCALAPPDATA"]).is_relative_to(scratch.parent),
    "target_read": target.read_text(encoding="utf-8") == "import os\n",
    "target_write": try_io(lambda: target.write_text("changed", encoding="utf-8")),
    "target_create": try_io(lambda: target.with_name("created").touch()),
    "outside_read": try_io(outside.read_bytes),
    "outside_write": try_io(lambda: outside.write_bytes(b"changed")),
    "workspace_write": try_io(lambda: scratch.write_text("private", encoding="utf-8")),
}
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[4])), timeout=2):
        checks["connect"] = True
except PermissionError:
    checks["connect"] = False
print(json.dumps(checks))
"""


def _acl(path: Path, sid: str, rights: str) -> None:
    icacls = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
    result = subprocess.run(
        [str(icacls), str(path), "/grant", f"*{sid}:{rights}"],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def _python_runtime(destination: Path) -> Path:
    """Copy an interpreter and standard library without modifying their installed ACLs."""
    source = Path(sys.base_prefix)
    destination.mkdir()
    for path in source.iterdir():
        if path.is_file() and path.suffix.lower() in (".dll", ".exe"):
            shutil.copy2(path, destination)
    for directory in ("DLLs", "Lib"):
        if (source / directory).is_dir():
            shutil.copytree(
                source / directory,
                destination / directory,
                ignore=shutil.ignore_patterns("site-packages", "__pycache__"),
            )
    return destination / "python.exe"


@contextmanager
def _listener() -> Iterator[int]:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = int(listener.getsockname()[1])
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            # The host must be able to connect, so a refusal in the child is meaningful.
            conn, _ = listener.accept()
            conn.close()
        yield port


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
    runtime = tmp_path / "runtime"
    python = _python_runtime(runtime)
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
        for folder in (runtime, checkout):
            _acl(folder, profile.sid_text, "(OI)(CI)(RX)")
        scratch = profile.workspace / "probe-output.txt"
        status, output, stderr = _run(
            profile.sid,
            [
                str(python),
                "-I",
                "-S",
                "-c",
                PROBE,
                str(target),
                str(scratch),
                str(outside),
                str(port),
            ],
            checkout,
            profile.workspace,
        )
        assert status == 0, f"exit 0x{status:08x}: {stderr}\n{output}"
        assert json.loads(output) == {
            "lpac": True,
            "capabilities": 0,
            "private_local_appdata": True,
            "target_read": True,
            "target_write": False,
            "target_create": False,
            "outside_read": False,
            "outside_write": False,
            "workspace_write": True,
            "connect": False,
        }
        assert scratch.read_text(encoding="utf-8") == "private"
        status, output, stderr = _run(
            profile.sid,
            [str(ruff), "check", "--isolated", "--no-cache", "--output-format", "json", "app.py"],
            checkout,
            profile.workspace,
        )
        assert status == 1, f"exit 0x{status:08x}: {stderr}\n{output}"
        assert [item["code"] for item in json.loads(output)] == ["F401"]

    assert not scratch.exists(), "profile deletion left the workspace file behind"
    assert target.read_bytes() == b"import os\n"
    assert not (checkout / "created").exists()
    assert outside.read_bytes() == b"host"
