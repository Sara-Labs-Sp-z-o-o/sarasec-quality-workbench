"""Safe subprocess execution (spec section 8).

Fixed argument arrays, no shell, allowlisted binaries, scrubbed environment,
temp workspace outside the target, process-group termination on timeout or
cancellation, and hard output caps.
"""

from __future__ import annotations

import contextlib
import functools
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import IO

from sarasec.core.winjob import JobObject

IS_WINDOWS = sys.platform == "win32"
POLL_INTERVAL_S = 0.02
KILL_GRACE_S = 2.0
PROXY_VARS = frozenset(
    name.lower()
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "FTP_PROXY",
        "REQUESTS_CA_BUNDLE",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_CA_BUNDLE",
    )
)
_WINDOWS_ENV = ("SYSTEMROOT", "COMSPEC", "PATHEXT")


class ExecError(Exception):
    """The command was refused before anything ran."""


class ExecStatus(StrEnum):
    COMPLETED = "completed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    OUTPUT_LIMIT = "output_limit"
    FAILED_TO_START = "failed_to_start"


@dataclass(frozen=True)
class CommandPolicy:
    """Which binaries may run and where they may be found."""

    allowed_binaries: frozenset[str]
    search_path: str = field(default_factory=lambda: os.environ.get("PATH", os.defpath))
    # Commands that do not declare ``network=True`` run inside an OS network sandbox, or
    # are refused when none is available. Disable only for harmless local test commands.
    isolate_network: bool = True


@dataclass(frozen=True)
class CommandSpec:
    argv: tuple[str, ...]
    cwd: Path
    timeout_s: float = 60.0
    max_output_bytes: int = 1_000_000
    cpu_seconds: int | None = None
    max_file_bytes: int | None = None
    network: bool = False
    env_passthrough: tuple[str, ...] = ()
    extra_env: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ExecResult:
    status: ExecStatus
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    duration_s: float
    truncated: bool
    detail: str | None = None

    @property
    def ok(self) -> bool:
        return self.status is ExecStatus.COMPLETED and self.exit_code == 0


def safe_path_arg(path: str) -> str:
    """Prevent a hostile filename such as '-rf' from being parsed as an option."""
    if "\x00" in path:
        raise ExecError("path contains NUL")
    return f"./{path}" if path.startswith("-") else path


def resolve_binary(name: str, policy: CommandPolicy, cwd: Path) -> str:
    if not name or os.sep in name or "/" in name or "\\" in name:
        raise ExecError(f"binary must be a bare allowlisted name, got {name!r}")
    if name not in policy.allowed_binaries:
        raise ExecError(f"binary not allowlisted: {name!r}")
    found = shutil.which(name, path=policy.search_path)
    if found is None:
        raise ExecError(f"binary not found on trusted search path: {name!r}")
    resolved = Path(found).resolve()
    root = cwd.resolve()
    if resolved == root or root in resolved.parents:
        raise ExecError(f"refusing to run a binary located inside the target: {resolved}")
    return str(resolved)


def build_env(spec: CommandSpec, policy: CommandPolicy, workspace: Path) -> dict[str, str]:
    env: dict[str, str] = {
        "PATH": policy.search_path,
        "HOME": str(workspace),
        "USERPROFILE": str(workspace),
        "TMPDIR": str(workspace),
        "TEMP": str(workspace),
        "TMP": str(workspace),
        "LC_ALL": "C.UTF-8" if not IS_WINDOWS else "",
        "PYTHONDONTWRITEBYTECODE": "1",
        "NO_COLOR": "1",
    }
    if IS_WINDOWS:
        env.pop("LC_ALL")
        for key in _WINDOWS_ENV:
            if key in os.environ:
                env[key] = os.environ[key]
    for name in (*spec.env_passthrough, *spec.extra_env):
        if name.lower() in PROXY_VARS:
            raise ExecError(f"proxy/CA environment variable not permitted: {name}")
    for name in spec.env_passthrough:
        if name in os.environ:
            env[name] = os.environ[name]
    env.update(spec.extra_env)
    return env


_DARWIN_SANDBOX = "/usr/bin/sandbox-exec"
_DARWIN_PROFILE = "(version 1)(allow default)(deny network*)"


def _probe(wrapper: tuple[str, ...]) -> bool:
    true = shutil.which("true", path="/usr/bin:/bin")
    if true is None:
        return False
    try:
        done = subprocess.run(  # noqa: S603
            [*wrapper, true], capture_output=True, timeout=10, check=False, stdin=subprocess.DEVNULL
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


@functools.lru_cache(maxsize=1)
def network_isolation_wrapper() -> tuple[str, ...] | None:
    """Argv prefix that denies all network access to the wrapped command, or None.

    macOS uses sandbox-exec; Linux uses an unprivileged network namespace. The wrapper
    is verified once by running a trivial command. Windows has no supported mechanism
    yet, so offline execution is refused there rather than silently unenforced.
    """
    candidate: tuple[str, ...] | None = None
    if sys.platform == "darwin" and Path(_DARWIN_SANDBOX).exists():
        candidate = (_DARWIN_SANDBOX, "-p", _DARWIN_PROFILE)
    elif sys.platform.startswith("linux"):
        unshare = shutil.which("unshare", path="/usr/bin:/bin")
        if unshare:
            candidate = (unshare, "--net", "--map-root-user", "--")
    return candidate if candidate and _probe(candidate) else None


def _limits(spec: CommandSpec) -> None:  # pragma: no cover - runs in the child
    if sys.platform == "win32":
        return
    import resource

    if spec.cpu_seconds is not None:
        resource.setrlimit(resource.RLIMIT_CPU, (spec.cpu_seconds, spec.cpu_seconds))
    if spec.max_file_bytes is not None:
        resource.setrlimit(resource.RLIMIT_FSIZE, (spec.max_file_bytes, spec.max_file_bytes))


def _killpg(pid: int, *, hard: bool) -> None:
    if sys.platform == "win32":
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signal.SIGKILL if hard else signal.SIGTERM)


def _attach_job(proc: subprocess.Popen[bytes]) -> JobObject | None:
    """Put a freshly started process into a kill-on-close job (Windows only)."""
    job = JobObject()
    try:
        job.assign(int(getattr(proc, "_handle")))  # noqa: B009
    except OSError:
        job.close()
        if proc.poll() is not None:
            return None  # already exited; nothing left to track
        raise
    return job


def _kill_tree(proc: subprocess.Popen[bytes], job: JobObject | None = None) -> None:
    if sys.platform == "win32":
        if job is not None:
            job.terminate()  # covers descendants even after the parent has exited
        else:
            subprocess.run(  # noqa: S603
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],  # noqa: S607
                capture_output=True,
                check=False,
            )
        return
    if proc.poll() is not None:
        _killpg(proc.pid, hard=True)
        return
    _killpg(proc.pid, hard=False)
    deadline = time.monotonic() + KILL_GRACE_S
    while time.monotonic() < deadline and proc.poll() is None:
        time.sleep(POLL_INTERVAL_S)
    _killpg(proc.pid, hard=True)


class _Capture:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.chunks: list[bytes] = []
        self.size = 0
        self.exceeded = threading.Event()
        self._lock = threading.Lock()

    def feed(self, stream: IO[bytes] | None, chunk_size: int = 65536) -> None:
        if stream is None:
            return
        read = getattr(stream, "read1", None) or stream.read
        while True:
            try:
                data = read(chunk_size)
            except (OSError, ValueError):
                return
            if not data:
                return
            with self._lock:
                room = self.limit - self.size
                if room > 0:
                    self.chunks.append(data[:room])
                    self.size += min(len(data), room)
                if len(data) > room:
                    self.exceeded.set()

    def value(self) -> bytes:
        with self._lock:
            return b"".join(self.chunks)


def run_command(
    spec: CommandSpec,
    policy: CommandPolicy,
    cancel: threading.Event | None = None,
) -> ExecResult:
    """Run one allowlisted command. ExecError means refusal; runtime failures are results."""
    if not spec.argv or any(not isinstance(a, str) or "\x00" in a for a in spec.argv):
        raise ExecError("argv must be a non-empty sequence of NUL-free strings")
    if spec.timeout_s <= 0 or spec.max_output_bytes <= 0:
        raise ExecError("timeout and output cap must be positive")
    cwd = spec.cwd.resolve()
    if not cwd.is_dir():
        raise ExecError(f"working directory does not exist: {cwd}")
    binary = resolve_binary(spec.argv[0], policy, cwd)
    argv = [binary, *spec.argv[1:]]
    if policy.isolate_network and not spec.network:
        wrapper = network_isolation_wrapper()
        if wrapper is None:
            raise ExecError(
                "cannot enforce offline execution on this platform; refusing to run the command"
            )
        argv = [*wrapper, *argv]

    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="sarasec-run-") as tmp:
        workspace = Path(tmp)
        if cwd == workspace.resolve() or cwd in workspace.resolve().parents:
            raise ExecError("workspace must be outside the target checkout")
        env = build_env(spec, policy, workspace)
        kwargs: dict[str, object] = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
            if spec.cpu_seconds is not None or spec.max_file_bytes is not None:
                kwargs["preexec_fn"] = lambda: _limits(spec)
        try:
            proc = subprocess.Popen(  # noqa: S603
                argv,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                **kwargs,  # type: ignore[call-overload]
            )
        except OSError as exc:
            return ExecResult(
                ExecStatus.FAILED_TO_START,
                None,
                b"",
                b"",
                time.monotonic() - start,
                False,
                f"{type(exc).__name__}: {exc.strerror}",
            )

        job: JobObject | None = None
        if sys.platform == "win32":
            try:
                job = _attach_job(proc)
            except OSError as exc:
                _kill_tree(proc)
                with contextlib.suppress(Exception):
                    proc.wait(timeout=KILL_GRACE_S)
                return ExecResult(
                    ExecStatus.FAILED_TO_START,
                    None,
                    b"",
                    b"",
                    time.monotonic() - start,
                    False,
                    f"cannot contain the process tree: {exc.strerror}",
                )

        out, err = _Capture(spec.max_output_bytes), _Capture(spec.max_output_bytes)
        threads = [
            threading.Thread(target=out.feed, args=(proc.stdout,), daemon=True),
            threading.Thread(target=err.feed, args=(proc.stderr,), daemon=True),
        ]
        for t in threads:
            t.start()

        status = ExecStatus.COMPLETED
        deadline = start + spec.timeout_s
        try:
            while proc.poll() is None:
                if cancel is not None and cancel.is_set():
                    status = ExecStatus.CANCELLED
                    break
                if out.exceeded.is_set() or err.exceeded.is_set():
                    status = ExecStatus.OUTPUT_LIMIT
                    break
                if time.monotonic() >= deadline:
                    status = ExecStatus.TIMEOUT
                    break
                time.sleep(POLL_INTERVAL_S)
        except BaseException:
            _kill_tree(proc, job)
            raise
        finally:
            if sys.platform == "win32":
                _kill_tree(proc, job)  # also reaps descendants after a normal exit
            elif status is not ExecStatus.COMPLETED or proc.poll() is None:
                _kill_tree(proc)
            else:
                _killpg(proc.pid, hard=True)  # reap stragglers in the group
            with contextlib.suppress(Exception):
                proc.wait(timeout=KILL_GRACE_S)
            for t in threads:
                t.join(timeout=KILL_GRACE_S)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    with contextlib.suppress(Exception):
                        stream.close()
            if job is not None:
                job.close()

        truncated = out.exceeded.is_set() or err.exceeded.is_set()
        if status is ExecStatus.COMPLETED and truncated:
            status = ExecStatus.OUTPUT_LIMIT
        return ExecResult(
            status,
            proc.returncode if status is ExecStatus.COMPLETED else None,
            out.value(),
            err.value(),
            time.monotonic() - start,
            truncated,
        )


def argv_of(*parts: str | Sequence[str]) -> tuple[str, ...]:
    flat: list[str] = []
    for p in parts:
        flat.extend([p] if isinstance(p, str) else list(p))
    return tuple(flat)
