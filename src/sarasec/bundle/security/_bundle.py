"""Shared helpers for the default quality bundle checks (standard library only).

These scripts run under the host's bounded runner, protocol 1: the checkout is the working
directory, nothing outside the private workspace is writable and the network is denied. Tool
output and report files are untrusted data. They are parsed strictly, bounded, and only ever
turned into findings; nothing read from them is executed or used as a command.

Every check ends in one of three honest outcomes: findings with coverage (the host decides
whether that is a pass), zero coverage with a reason (the host reports ``incomplete``), or a
non-zero exit with a message (the host reports ``error``). A check never invents coverage.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import json
import os
import re
import select
import signal
import stat
import struct
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import IO, Any, NamedTuple, NoReturn
from xml.parsers import expat

PROTOCOL = 1
MAX_FINDINGS = 1000  # the host rejects more
MAX_ARTIFACTS = 32
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
MAX_TOOL_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_TOOL_STDERR_BYTES = 1024 * 1024
TOOL_TIMEOUT_S = 240
MAX_MESSAGE = 400
MAX_PATH = 512
_MAX_SUFFIX_PARTS = 24
_RULE_CHARS = re.compile(r"[^A-Za-z0-9_.:/-]")
_DRIVE = re.compile(r"^[A-Za-z]:")
_GLOB_CHARS = frozenset("*?[")


class CheckError(Exception):
    """The check cannot give a trustworthy answer; the host reports ``error``."""


class ToolTimeout(CheckError):
    """A tool ran past its time limit and was killed."""


class ToolOverflow(CheckError):
    """A tool wrote more output than allowed and was killed."""


@dataclass
class Result:
    findings: list[dict[str, Any]] = field(default_factory=list)
    analyzed: int = 0
    unit: str = "files"
    detail: str | None = None
    tool_version: str | None = None
    versions: dict[str, str] = field(default_factory=dict)


# ---- protocol --------------------------------------------------------------------------


def clean(text: object, limit: int) -> str:
    """Printable, single-spaced and bounded: control characters never leave the check."""
    value = "".join(" " if ord(c) < 32 or ord(c) == 127 else c for c in str(text))
    return value.strip()[:limit]


def request() -> tuple[str, dict[str, Any]]:
    if os.environ.get("SARASEC_PROTOCOL") != str(PROTOCOL):
        raise CheckError("unsupported plugin protocol version")
    check = os.environ.get("SARASEC_CHECK_ID", "")
    try:
        config = json.loads(os.environ.get("SARASEC_CHECK_CONFIG", "{}"))
    except ValueError as exc:
        raise CheckError("check configuration is not valid JSON") from exc
    if not check or not isinstance(config, dict):
        raise CheckError("malformed check request")
    return check, config


def finding(
    rule: str,
    severity: str,
    path: str,
    message: str,
    *,
    line: int | None = None,
    end_line: int | None = None,
    symbol: str | None = None,
    context: str | None = None,
    guidance: str | None = None,
    diagnostic: str | None = None,
    confidence: str = "high",
    category: str = "quality",
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "rule_id": _RULE_CHARS.sub("_", clean(rule, 128)) or "unknown",
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "path": clean(path, MAX_PATH) or "<unknown>",
        "message": clean(message, MAX_MESSAGE) or "(no message)",
    }
    if isinstance(line, int) and not isinstance(line, bool) and 1 <= line <= 2**31:
        span: dict[str, int] = {"line_start": line}
        if isinstance(end_line, int) and not isinstance(end_line, bool) and line <= end_line:
            span["line_end"] = min(end_line, 2**31)
        body["span"] = span
    if symbol:
        body["symbol"] = clean(symbol, 256)
    if context:
        body["context"] = clean(context, 1000)
    if guidance:
        body["remediation_guidance"] = clean(guidance, MAX_MESSAGE)
    if diagnostic:
        body["source_diagnostic_id"] = clean(diagnostic, 128)
    return body


def _sort_key(f: dict[str, Any]) -> tuple[str, int, str, str]:
    return (f["path"], f.get("span", {}).get("line_start", 0), f["rule_id"], f["message"])


def main(run: Callable[[dict[str, Any]], Result]) -> int:
    """Run one check and print its protocol output. Returns the process exit status."""
    try:
        check, config = request()
        result = run(config)
        findings = sorted(result.findings, key=_sort_key)
        detail = result.detail
        if len(findings) > MAX_FINDINGS:
            note = f"truncated to {MAX_FINDINGS} of {len(findings)} findings"
            detail = f"{note}; {detail}" if detail else note
            findings = findings[:MAX_FINDINGS]
        coverage: dict[str, Any] = {"analyzed": max(0, result.analyzed), "unit": result.unit}
        if detail:
            coverage["detail"] = clean(detail, 200)
        body: dict[str, Any] = {
            "protocol": PROTOCOL,
            "check": check,
            "findings": findings,
            "coverage": coverage,
        }
        if result.tool_version:
            body["tool_version"] = clean(result.tool_version, 64)
        if result.versions:
            pairs = sorted(result.versions.items())[:16]
            body["scanner_versions"] = {clean(k, 64): clean(v, 64) for k, v in pairs}
        sys.stdout.write(json.dumps(body, sort_keys=True))
    except CheckError as exc:
        sys.stderr.write(clean(exc, 400) + "\n")
        return 1
    return 0


# ---- tools -----------------------------------------------------------------------------


def _drain(stream: IO[bytes], cap: int, sink: bytearray, over: threading.Event) -> None:
    """Copy a pipe into ``sink``, stopping and flagging the moment it would exceed ``cap``."""
    while chunk := stream.read(65536):
        if len(sink) + len(chunk) > cap:
            over.set()
            return
        sink += chunk


_POSIX = os.name == "posix"


class _ExitWatch:
    """Notice the tool's exit without reaping it.

    A reaped leader frees its PID, and so its process-group ID, for reuse; signalling the group
    after that could reach an unrelated process. An exited but unreaped (zombie) leader keeps
    the ID reserved. Linux uses ``waitid(WNOWAIT)`` and macOS a kqueue ``NOTE_EXIT`` event. Where
    neither exists ``poll()`` reaps the leader and the group is not signalled afterwards. If the
    macOS watch cannot be set up or breaks, ``failed`` is set and the caller kills the group
    while the leader is still unreaped.
    """

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc = proc
        self.failed: str | None = None
        self._done = False
        self._kq: Any = None
        if _POSIX and sys.platform == "darwin":
            try:
                kq = select.kqueue()
            except OSError as exc:
                self.failed = f"cannot watch the tool for exit: {exc.strerror}"
                return
            event = select.kevent(
                proc.pid,
                filter=select.KQ_FILTER_PROC,
                flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                fflags=select.KQ_NOTE_EXIT,
            )
            try:
                kq.control([event], 0, 0)
            except ProcessLookupError:
                kq.close()
                self._done = True  # already exited, and still unreaped
            except OSError as exc:
                kq.close()
                self.failed = f"cannot watch the tool for exit: {exc.strerror}"
            else:
                self._kq = kq

    @property
    def group_reserved(self) -> bool:
        return self.proc.returncode is None

    def exited(self) -> bool:
        if self._done or self.proc.returncode is not None:
            return True
        if self._kq is not None:
            try:
                fired = bool(self._kq.control(None, 1, 0))
            except OSError as exc:
                self.failed = f"lost the tool exit watch: {exc.strerror}"
                return False
            if fired:
                self._done = True
            return self._done
        if self.failed is None and _POSIX and hasattr(os, "waitid"):
            try:
                options = os.WEXITED | os.WNOHANG | os.WNOWAIT
                self._done = os.waitid(os.P_PID, self.proc.pid, options) is not None
                return self._done
            except ChildProcessError:
                pass
        return self.proc.poll() is not None

    def close(self) -> None:
        if self._kq is not None:
            self._kq.close()
            self._kq = None


def _kill(watch: _ExitWatch) -> None:
    """Kill the tool and, where there are process groups, everything it started.

    A descendant that outlives the tool keeps the output pipes open, so the readers would wait
    for it and the time limit would not hold. This runs after a normal exit too, because the
    tool's children may still be running then, but only while the leader is unreaped.
    """
    proc = watch.proc
    try:
        if not _POSIX:
            if proc.poll() is None:
                proc.kill()
        elif watch.group_reserved:
            os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


_PR_SET_CHILD_SUBREAPER = 36


def _process_table() -> dict[int, tuple[int, str]]:
    """Every visible process as ``pid -> (parent pid, state)``, from ``/proc``."""
    table: dict[int, tuple[int, str]] = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as handle:
                data = handle.read().decode("utf-8", "replace")
        except OSError:
            continue  # gone between the listing and the read
        fields = data.rpartition(")")[2].split()  # the command name may hold spaces and ")"
        if len(fields) >= 2 and fields[1].isdigit():
            table[int(name)] = (int(fields[1]), fields[0])
    return table


def _descendants() -> dict[int, str]:
    """This process's descendants by ancestry, as ``pid -> state``."""
    table = _process_table()
    children: dict[int, list[int]] = {}
    for pid, (parent, _) in table.items():
        children.setdefault(parent, []).append(pid)
    found: dict[int, str] = {}
    stack = [os.getpid()]
    while stack:
        for child in children.get(stack.pop(), ()):
            if child not in found:
                found[child] = table[child][1]
                stack.append(child)
    return found


class _Containment:
    """Stops every process a tool started, however it detached, once the tool is done.

    The check marks itself a child subreaper (``PR_SET_CHILD_SUBREAPER``): a descendant whose
    parent exits is adopted by this process instead of by init, so the whole tree stays reachable
    by ancestry. That does not depend on the process group, the session or the environment, all
    of which a test command can change. Processes that existed before the run are left alone.
    This is a guarantee. macOS has no such mechanism, see :class:`_BestEffortContainment`.
    """

    best_effort = False

    def tag(self, env: dict[str, str] | None) -> dict[str, str] | None:
        return env

    def observe(self) -> None:
        """Nothing to track while the tool runs: adoption keeps every descendant reachable."""

    def pipes(self, *fds: int) -> None:
        """Nothing to remember: every descendant is found by ancestry."""

    def __init__(self) -> None:
        if not (sys.platform.startswith("linux") and os.path.isdir("/proc/self")):
            raise CheckError(
                "stopping every process a test command started needs Linux (/proc) or macOS"
            )
        try:
            self._prctl = ctypes.CDLL(None, use_errno=True).prctl
            adopted = self._prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0
        except (OSError, AttributeError):
            adopted = False
        if not adopted:
            raise CheckError("cannot adopt orphaned processes, so they could not be stopped")
        self._before = set(_descendants())

    def sweep(self) -> None:
        """Kill what the tool left behind and reap it; fail if something will not die."""
        for _ in range(60):
            left = {p for p, state in _descendants().items() if state not in "ZX"} - self._before
            if not left:
                break
            for pid in left:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.kill(pid, signal.SIGKILL)
            time.sleep(0.025)
        else:
            raise CheckError("a process started by the tool could not be stopped")
        for pid, state in _descendants().items():
            if state == "Z" and pid not in self._before:
                with contextlib.suppress(ChildProcessError):
                    os.waitpid(pid, os.WNOHANG)  # an adopted zombie; others are not ours

    def release(self) -> None:
        with contextlib.suppress(OSError):
            self._prctl(_PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)


_TAG_VAR = "SARASEC_CONTAINMENT_TAG"
_PROC_PIDTBSDINFO = 3
_PROC_PIDVNODEPATHINFO = 9
_VNODE_PATH_INFO_SIZE = 2352
_CWD_OFFSET = 152  # the current directory follows a 152 byte vnode_info in proc_vnodepathinfo
_CTL_KERN, _KERN_PROCARGS2 = 1, 49
_SZOMB = 5
_PROC_PIDLISTFDS = 1
_PROC_PIDFDPIPEINFO = 6
_PROX_FDTYPE_PIPE = 6
_PIPE_INFO_SIZE = 184  # a proc_fileinfo of 24 bytes, then a pipe_info with the handles at 160, 168
_HANDLE = 160
_Identity = tuple[int, int, int]  # pid, start seconds, start microseconds: a pid alone is reused


class _BsdInfo(ctypes.Structure):
    """``struct proc_bsdinfo`` from ``<sys/proc_info.h>``."""

    _fields_ = [
        ("flags", ctypes.c_uint32),
        ("status", ctypes.c_uint32),
        ("xstatus", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("ruid", ctypes.c_uint32),
        ("rgid", ctypes.c_uint32),
        ("svuid", ctypes.c_uint32),
        ("svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16),
        ("name", ctypes.c_char * 32),
        ("nfiles", ctypes.c_uint32),
        ("pgid", ctypes.c_uint32),
        ("pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("nice", ctypes.c_int32),
        ("start_sec", ctypes.c_uint64),
        ("start_usec", ctypes.c_uint64),
    ]


class _BestEffortContainment:
    """Stops what a tool started on macOS, as far as macOS lets a process find it.

    macOS has no child subreaper, no PID namespace and no working ``NOTE_TRACK``, so a process
    whose parent exits is adopted by ``launchd`` and nothing ties it to the run any more. This
    class therefore looks for descendants by three independent signs and kills what any of them
    finds, among processes of the same user that did not exist before the run:

    * ancestry, watched while the tool runs (``observe``) and once more at the end, so a process
      seen as a descendant is remembered by pid and start time even after it is orphaned;
    * the output pipes: a process that still holds the write end of a pipe the tool's output is
      read from is found whatever else it changed. Without this the run could not end, because
      the readers wait for that process;
    * an environment tag every process started by the tool inherits, which survives a new
      session, a double fork, a ``chdir`` and closed descriptors, but cannot be read from Apple's
      own system binaries (``/bin/sleep``, ``/bin/sh``);
    * for an orphan adopted by ``launchd``, a working directory inside the tool's own, when that
      is a private directory and not ``/`` or the home directory.

    It can still miss a process that is created and orphaned between two observations, has closed
    the pipes, drops the tag or cannot show it and leaves the working directory, so this is not a
    guarantee and callers must say so. Linux has one, see :class:`_Containment`. A process that
    keeps the pipes open and still cannot be found makes the run an error and never a hang.
    """

    best_effort = True

    def __init__(self, cwd: str | None) -> None:
        libc = ctypes.CDLL(None, use_errno=True)
        void, cint = ctypes.c_void_p, ctypes.c_int
        libc.proc_listallpids.argtypes = [void, cint]
        libc.proc_pidinfo.argtypes = [cint, cint, ctypes.c_uint64, void, cint]
        libc.proc_pidfdinfo.argtypes = [cint, cint, cint, void, cint]
        libc.sysctl.argtypes = [void, ctypes.c_uint, void, void, void, ctypes.c_size_t]
        for name in ("proc_listallpids", "proc_pidinfo", "proc_pidfdinfo", "sysctl"):
            getattr(libc, name).restype = cint
        self._libc = libc
        self._uid = os.getuid()
        self._needle = f"{_TAG_VAR}={os.urandom(8).hex()}".encode()
        real = os.path.realpath(cwd) if cwd else None
        # Only a private directory identifies the tool's processes; "/" or the home directory
        # would match whatever launchd started there.
        broad = {os.sep, os.path.realpath(os.path.expanduser("~"))}
        self._cwd = None if real in broad else real
        self._seen: set[_Identity] = set()
        self._handles: set[int] = set()  # the read ends of the tool's output pipes
        self._before = set(self._table())

    def pipes(self, *fds: int) -> None:
        """Remember the read ends of the pipes the tool's output is read from."""
        for fd in fds:
            info = self._pipe(os.getpid(), fd)
            if info is not None:
                self._handles.add(info[0])

    def tag(self, env: dict[str, str] | None) -> dict[str, str]:
        name, _, value = self._needle.decode().partition("=")
        return {**(os.environ if env is None else env), name: value}

    def _table(self) -> dict[_Identity, _BsdInfo]:
        size = 4096
        while True:
            pids = (ctypes.c_int * size)()
            count = self._libc.proc_listallpids(pids, ctypes.sizeof(pids))
            if count <= 0:  # an empty list would read as "nothing is left running"
                raise CheckError("cannot list processes, so the ones a tool starts cannot be found")
            if count < size or size >= 1 << 20:
                break
            size *= 4
        table: dict[_Identity, _BsdInfo] = {}
        for pid in list(pids)[:count]:
            info = self._info(pid)
            if info is not None:
                table[(pid, info.start_sec, info.start_usec)] = info
        return table

    def _info(self, pid: int) -> _BsdInfo | None:
        info = _BsdInfo()
        done = self._libc.proc_pidinfo(
            pid, _PROC_PIDTBSDINFO, 0, ctypes.byref(info), ctypes.sizeof(info)
        )
        return info if done == ctypes.sizeof(info) else None

    def _tagged(self, pid: int) -> bool:
        """Whether the process was started with this run's tag in its environment."""
        mib = (ctypes.c_int * 3)(_CTL_KERN, _KERN_PROCARGS2, pid)
        size = ctypes.c_size_t(0)
        if self._libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or not size.value:
            return False
        buffer = ctypes.create_string_buffer(size.value)
        if self._libc.sysctl(mib, 3, buffer, ctypes.byref(size), None, 0) != 0:
            return False
        return self._needle in buffer.raw[: size.value]

    def _pipe(self, pid: int, fd: int) -> tuple[int, int] | None:
        """A pipe descriptor's own handle and its peer's, or ``None`` when it cannot be read."""
        buffer = ctypes.create_string_buffer(_PIPE_INFO_SIZE)
        done = self._libc.proc_pidfdinfo(pid, fd, _PROC_PIDFDPIPEINFO, buffer, _PIPE_INFO_SIZE)
        if done != _PIPE_INFO_SIZE:
            return None
        own, peer = struct.unpack_from("<QQ", buffer.raw, _HANDLE)
        return own, peer

    def _holds_pipe(self, pid: int) -> bool:
        """Whether the process holds the write end of a pipe the tool's output is read from."""
        if not self._handles:
            return False
        fds = (ctypes.c_int * 2 * 1024)()
        done = self._libc.proc_pidinfo(pid, _PROC_PIDLISTFDS, 0, fds, ctypes.sizeof(fds))
        for index in range(max(done, 0) // 8):
            fd, kind = fds[index]
            if kind == _PROX_FDTYPE_PIPE:
                info = self._pipe(pid, fd)
                if info is not None and info[1] in self._handles:
                    return True
        return False

    def _in_cwd(self, pid: int) -> bool:
        if self._cwd is None:
            return False
        buffer = ctypes.create_string_buffer(_VNODE_PATH_INFO_SIZE)
        done = self._libc.proc_pidinfo(
            pid, _PROC_PIDVNODEPATHINFO, 0, buffer, _VNODE_PATH_INFO_SIZE
        )
        if done != _VNODE_PATH_INFO_SIZE:
            return False
        path = (
            buffer.raw[_CWD_OFFSET : _CWD_OFFSET + 1024].split(b"\0")[0].decode("utf-8", "replace")
        )
        return path == self._cwd or path.startswith(self._cwd + os.sep)

    def _descendants(self, table: dict[_Identity, _BsdInfo]) -> set[_Identity]:
        children: dict[int, list[_Identity]] = {}
        for ident, info in table.items():
            children.setdefault(info.ppid, []).append(ident)
        found: set[_Identity] = set()
        stack = [os.getpid()]
        while stack:
            for ident in children.get(stack.pop(), ()):
                if ident not in found:
                    found.add(ident)
                    stack.append(ident[0])
        return found

    def observe(self) -> None:
        """Remember every descendant alive right now, so that an orphan is still recognised."""
        table = self._table()
        self._seen |= self._descendants(table) - self._before

    def _left(self) -> dict[_Identity, _BsdInfo]:
        table = self._table()
        self._seen |= self._descendants(table) - self._before
        left: dict[_Identity, _BsdInfo] = {}
        for ident, info in table.items():
            if ident in self._before or info.uid != self._uid or info.status == _SZOMB:
                continue
            if (
                ident in self._seen
                or self._holds_pipe(ident[0])
                or self._tagged(ident[0])
                or (info.ppid == 1 and self._in_cwd(ident[0]))
            ):
                left[ident] = info
        return left

    def sweep(self) -> None:
        """Kill what the tool left behind; fail if something will not die."""
        for _ in range(60):
            left = self._left()
            if not left:
                return
            for ident in left:
                now = self._info(ident[0])
                if now is not None and (now.start_sec, now.start_usec) == ident[1:]:
                    with contextlib.suppress(ProcessLookupError, PermissionError):
                        os.kill(ident[0], signal.SIGKILL)
            time.sleep(0.025)
        raise CheckError("a process started by the tool could not be stopped")

    def release(self) -> None:
        """Nothing was changed in this process, so there is nothing to give back."""


def _containment(cwd: str | None) -> _Containment | _BestEffortContainment:
    if sys.platform == "darwin":
        return _BestEffortContainment(cwd)
    return _Containment()


def containment_note() -> str:
    """What a result must say about stopping a test command's processes, when it is not certain."""
    if sys.platform == "darwin":
        return (
            "stopping processes a test command detached from its parent is best effort on macOS, "
            "not guaranteed as it is on Linux"
        )
    return ""


def run_tool(
    argv: list[str],
    *,
    timeout: float = TOOL_TIMEOUT_S,
    max_stdout: int = MAX_TOOL_OUTPUT_BYTES,
    max_stderr: int = MAX_TOOL_STDERR_BYTES,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    contain: bool = False,
) -> subprocess.CompletedProcess[bytes]:
    """Run a tool with a fixed argument list. The host sandbox applies; no shell is involved.

    Both output streams are capped while they are read, and the tool is killed the moment either
    cap is exceeded, so a noisy or runaway tool cannot exhaust memory before being rejected.
    With ``contain`` every process the tool started is also stopped, even one that left its
    process group, session or environment, before this returns; where that cannot be done it
    is an error.
    """
    name = clean(argv[0], 64)
    guard = _containment(cwd) if contain else None  # fails before anything starts if it cannot work
    if guard is not None:
        env = guard.tag(env)
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if sys.platform == "win32" else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=env,
            start_new_session=_POSIX,  # its own process group, so descendants can be killed too
        )
    except OSError as exc:
        if guard:
            guard.release()
        if isinstance(exc, FileNotFoundError):
            raise CheckError(f"required tool not found: {name}") from exc
        raise CheckError(f"{name} failed to start: {clean(exc, 100)}") from exc
    assert proc.stdout is not None and proc.stderr is not None
    if guard is not None:
        guard.pipes(proc.stdout.fileno(), proc.stderr.fileno())
    out, err = bytearray(), bytearray()
    over = threading.Event()
    readers = [
        threading.Thread(target=_drain, args=(proc.stdout, max_stdout, out, over), daemon=True),
        threading.Thread(target=_drain, args=(proc.stderr, max_stderr, err, over), daemon=True),
    ]
    for reader in readers:
        reader.start()
    watch = _ExitWatch(proc)
    deadline = time.monotonic() + timeout
    timed_out = False
    try:
        # Windows AppContainer may deny reopening NUL. A closed pipe gives the same EOF.
        if proc.stdin is not None:
            proc.stdin.close()
        while not watch.failed and not watch.exited():
            if over.is_set():
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            if guard is not None:
                guard.observe()
            over.wait(0.02 if guard is not None and guard.best_effort else 0.05)
    finally:
        _kill(watch)
        watch.close()
        proc.wait()
        try:
            if guard:  # before the readers are joined: a detached holder of the pipes ends here
                guard.sweep()
        finally:
            for reader in readers:
                reader.join(timeout=5)
            # A reader still waiting means some process kept the pipe open. Closing the buffered
            # stream would then block on the reader's lock, so leave it to the garbage collector
            # and report the run as an error instead of hanging past every time limit.
            held = any(reader.is_alive() for reader in readers)
            if not held:
                proc.stdout.close()
                proc.stderr.close()
            if guard:
                guard.release()
    if held:
        raise CheckError(f"{name} left a process running that holds its output and was not found")
    if watch.failed:
        raise CheckError(f"{name} was stopped: {watch.failed}")
    if over.is_set():
        raise ToolOverflow(f"{name} produced more output than allowed and was stopped")
    if timed_out:
        raise ToolTimeout(f"{name} timed out after {timeout:g}s")
    return subprocess.CompletedProcess(argv, proc.returncode, bytes(out), bytes(err))


def tail(data: bytes, limit: int = 200) -> str:
    return clean(data.decode("utf-8", "replace")[-limit:], limit)


def file_digest(path: Path) -> str | None:
    try:
        return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()[:12]
    except OSError:
        return None


# ---- paths -----------------------------------------------------------------------------


def option_paths(config: dict[str, Any], name: str) -> list[str]:
    """A string_list setting, validated again: a check never trusts its own caller's types."""
    raw = config.get(name, [])
    if not isinstance(raw, list) or not all(isinstance(p, str) for p in raw):
        raise CheckError(f"setting {name} must be a list of paths")
    return list(raw)


def safe_relative(path: str) -> str:
    """A repository-relative POSIX path with no parent steps, drive or control characters."""
    text = path.replace("\\", "/")
    if (
        not text
        or any(ord(c) < 32 for c in text)
        or text.startswith(("/", "~"))
        or _DRIVE.match(text)
    ):
        raise CheckError(f"path must be relative to the repository: {clean(path, 80)!r}")
    parts = [p for p in text.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        raise CheckError(f"path must not leave the repository: {clean(path, 80)!r}")
    if parts[0].startswith("-"):
        parts[0] = "./" + parts[0]  # never parsed as an option by a tool
    return "/".join(parts)


def locate(raw: str, root: str) -> str | None:
    """Map a path found in a report or tool output to a repository-relative POSIX path.

    A relative path is taken as written. An absolute path (a CI runner's checkout, a Windows
    drive) is mapped by stripping the checkout prefix, or else by the longest suffix that is a
    real file in this checkout. A path that cannot be placed returns ``None``; callers then use
    a stable reference to the report instead of inventing a location.
    """
    text = raw.replace("\\", "/")
    if not text or any(ord(c) < 32 for c in text):
        return None
    absolute = text.startswith("/") or bool(_DRIVE.match(text))
    parts = [p for p in text.split("/") if p not in ("", ".")]
    if parts and _DRIVE.match(parts[0]):
        parts = parts[1:]
    if not parts or ".." in parts:
        return None
    if not absolute:
        return "/".join(parts)[:MAX_PATH]
    # The host supplies this prefix for staged Windows runs. It is only used
    # for lexical mapping. Filesystem checks below still use the staged root.
    if original := os.environ.get("SARASEC_ORIGINAL_CHECKOUT"):
        path, original_root = PureWindowsPath(text), PureWindowsPath(original)
        if path.is_absolute() and path.is_relative_to(original_root):
            relative = path.relative_to(original_root)
            return relative.as_posix()[:MAX_PATH] if relative.parts else None
    for base_root in {root, os.path.realpath(root)}:
        base = [p for p in base_root.replace("\\", "/").split("/") if p]
        if base and _DRIVE.match(base[0]):
            base = base[1:]  # parts above had their drive removed too
        if len(parts) > len(base) and parts[: len(base)] == base:
            return "/".join(parts[len(base) :])[:MAX_PATH]
    for i in range(1, min(len(parts), _MAX_SUFFIX_PARTS)):
        if os.path.isfile(os.path.join(root, *parts[i:])):
            return "/".join(parts[i:])[:MAX_PATH]
    return None


def _glob_regex(pattern: str) -> re.Pattern[str]:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**", i):
            i += 2
            if pattern.startswith("/", i):
                out.append("(?:.*/)?")
                i += 1
            else:
                out.append(".*")
            continue
        out.append("[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$")


def glob_match(pattern: str, path: str) -> bool:
    """``*`` and ``?`` stay inside a path segment; ``**`` crosses segments."""
    return _glob_regex(pattern.replace("\\", "/")).match(path) is not None


# ---- source files ----------------------------------------------------------------------

MAX_SOURCE_FILES = 5000
MAX_SOURCE_BYTES = 1024 * 1024
SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".eggs",
        ".mypy_cache",
        ".nox",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "__pycache__",
        "node_modules",
        "site-packages",
        "venv",
    }
)


class Skip(NamedTuple):
    """Something a walk could not examine: a repository-relative path and the reason."""

    path: str
    reason: str

    def text(self) -> str:
        return f"{clean(self.path, 120)}: {self.reason}"


@dataclass(frozen=True)
class Walk:
    """The source files a check will read, and why anything it would have read is missing."""

    files: tuple[str, ...]  # repository-relative POSIX paths, sorted
    skipped: tuple[Skip, ...]  # files and directories that cannot be analysed
    truncated: bool  # more than MAX_SOURCE_FILES matched


def selected(rel: str, patterns: tuple[str, ...]) -> bool:
    """A pattern selects a path as a glob, as the path itself, or as a directory containing it."""
    for pattern in patterns:
        if glob_match(pattern, rel) or rel == pattern or rel.startswith(pattern.rstrip("/") + "/"):
            return True
    return False


def _may_contain_selection(rel_dir: str, include: tuple[str, ...]) -> bool:
    """True when something under this directory can be selected by ``include``."""
    return not include or any(
        selected(rel_dir, (p,)) or p.startswith(rel_dir + "/") or _GLOB_CHARS & set(p)
        for p in include
    )


def walk_source(
    suffixes: tuple[str, ...],
    include: Iterable[str] = (),
    exclude: Iterable[str] = (),
) -> Walk:
    """List the checkout's files with the given suffixes, bounded and without following links.

    ``include`` and ``exclude`` are repository-relative paths, directories or globs. Symbolic
    links, special files, files over ``MAX_SOURCE_BYTES`` and directories that cannot be listed
    are never read; they are reported in ``skipped`` so a check can say it did not see them
    instead of reporting full coverage. A directory the target excluded is not reported.
    """
    root = os.getcwd()
    # A leading "./" protects command arguments. Walk paths use repository spelling.
    inc = tuple(safe_relative(p).removeprefix("./") for p in include)
    exc = tuple(safe_relative(p).removeprefix("./") for p in exclude)
    files: list[str] = []
    skipped: list[Skip] = []
    truncated = False

    def unreadable(error: OSError) -> None:
        rel = os.path.relpath(str(error.filename or root), root).replace(os.sep, "/")
        if not selected(rel, exc):
            skipped.append(Skip(rel, "directory cannot be listed"))

    for current, dirs, names in os.walk(root, followlinks=False, onerror=unreadable):
        base = os.path.relpath(current, root).replace(os.sep, "/")
        kept: list[str] = []
        for d in sorted(dirs):
            if d in SKIP_DIRS:
                continue
            rel_dir = d if base == "." else f"{base}/{d}"
            if os.path.islink(os.path.join(current, d)):
                if not selected(rel_dir, exc) and _may_contain_selection(rel_dir, inc):
                    skipped.append(Skip(rel_dir, "symbolic link to a directory is not followed"))
                continue
            kept.append(d)
        dirs[:] = kept
        for name in sorted(names):
            if not name.endswith(suffixes):
                continue
            rel = name if base == "." else f"{base}/{name}"
            if (inc and not selected(rel, inc)) or selected(rel, exc):
                continue
            try:
                info = os.lstat(os.path.join(current, name))
            except OSError:
                skipped.append(Skip(rel, "cannot be read"))
                continue
            if not stat.S_ISREG(info.st_mode):
                skipped.append(Skip(rel, "not a regular file"))
            elif info.st_size > MAX_SOURCE_BYTES:
                skipped.append(Skip(rel, "larger than 1 MiB"))
            elif len(files) >= MAX_SOURCE_FILES:
                truncated = True
            else:
                files.append(rel)
    return Walk(tuple(sorted(files)), tuple(skipped), truncated)


def read_source(rel: str) -> str | None:
    """The text of a file from :func:`walk_source`, or ``None`` when it is not valid UTF-8."""
    try:
        with open(rel, "rb") as handle:
            data = handle.read(MAX_SOURCE_BYTES + 1)
    except OSError:
        return None
    if len(data) > MAX_SOURCE_BYTES:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def scan_result(
    findings: list[dict[str, Any]],
    walk: Walk,
    analyzed: int,
    unparsed: Iterable[str] = (),
    *,
    detail: str = "",
) -> Result:
    """Coverage for a scan of source files. Anything not examined makes the result incomplete.

    A check that reads files itself must not report coverage for files it skipped or could not
    parse: the findings are kept, but coverage is zero with the reason, which the host reads as
    ``incomplete``. A scan that examined every selected file reports them as the coverage.
    """
    problems = [
        *(s.text() for s in walk.skipped),
        *(f"{clean(p, 120)}: could not be parsed" for p in unparsed),
    ]
    if walk.truncated:
        problems.append(f"more than {MAX_SOURCE_FILES} files; narrow the paths")
    if problems:
        shown = "; ".join(problems[:3])
        more = f" (+{len(problems) - 3} more)" if len(problems) > 3 else ""
        return Result(findings, 0, "files", f"not fully analysed: {shown}{more}")
    return Result(findings, analyzed, "files", detail or f"{analyzed} files analysed")


# ---- report artifacts ------------------------------------------------------------------


@dataclass(frozen=True)
class Artifact:
    path: str  # repository-relative POSIX path
    data: bytes
    digest: str  # sha256 hex of the bytes


@dataclass(frozen=True)
class Artifacts:
    found: tuple[Artifact, ...]
    missing: tuple[str, ...]  # configured patterns that matched no file

    def fingerprint(self) -> str:
        """One stable identity for the exact set of reports that were read."""
        body = "".join(f"{a.path}\0{a.digest}\n" for a in self.found)
        return "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


def _no_links(root: Path, match: Path) -> None:
    current = root
    for part in match.relative_to(root).parts:
        current = current / part
        if stat.S_ISLNK(current.lstat().st_mode):
            raise CheckError(f"report path crosses a symbolic link: {clean(current.name, 80)}")


def find_artifacts(patterns: Iterable[str]) -> Artifacts:
    """Read the configured reports from the checkout.

    Patterns are repository-relative globs. Symbolic links, special files and oversized files
    are refused, so a report cannot point outside the checkout or exhaust memory.
    """
    root = Path.cwd()
    found: dict[str, Artifact] = {}
    missing: list[str] = []
    for pattern in patterns:
        rel = safe_relative(pattern)
        try:
            matches = sorted(root.glob(rel)) if _GLOB_CHARS & set(rel) else [root / rel]
            matches = [m for m in matches if os.path.lexists(m)]
        except (OSError, ValueError, NotImplementedError) as exc:
            raise CheckError(f"cannot expand report pattern {clean(pattern, 80)!r}") from exc
        if not matches:
            missing.append(clean(pattern, 80))
            continue
        for match in matches:
            posix = match.relative_to(root).as_posix()
            if posix in found:
                continue
            _no_links(root, match)
            try:
                info = match.lstat()
                if not stat.S_ISREG(info.st_mode):
                    if stat.S_ISDIR(info.st_mode) and not (_GLOB_CHARS & set(rel)):
                        raise CheckError(f"report is a directory, not a file: {clean(posix, 80)}")
                    continue  # a glob may also match directories
                if info.st_size > MAX_ARTIFACT_BYTES:
                    raise CheckError(f"report larger than 8 MiB is refused: {clean(posix, 80)}")
                data = match.read_bytes()
            except OSError as exc:
                raise CheckError(f"cannot read report {clean(posix, 80)}: {exc.strerror}") from exc
            if len(data) > MAX_ARTIFACT_BYTES:
                raise CheckError(f"report larger than 8 MiB is refused: {clean(posix, 80)}")
            found[posix] = Artifact(posix, data, hashlib.sha256(data).hexdigest())
            if len(found) > MAX_ARTIFACTS:
                raise CheckError(f"more than {MAX_ARTIFACTS} reports; narrow the patterns")
    return Artifacts(tuple(sorted(found.values(), key=lambda a: a.path)), tuple(missing))


def parse_json(artifact: Artifact) -> Any:
    try:
        return json.loads(artifact.data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CheckError(f"{artifact.path} is not valid JSON") from exc


def parse_xml(artifact: Artifact) -> ET.Element:
    """Parse a report, refusing DTDs and entity declarations (entity-expansion attacks).

    The bytes are first scanned by expat with handlers that refuse any document type or entity
    declaration, whatever the declared encoding; only a document that passes is built into a tree.
    """

    def refuse(*_: object) -> NoReturn:
        raise CheckError(f"{artifact.path}: XML with a DTD or entity declarations is refused")

    guard = expat.ParserCreate()
    guard.StartDoctypeDeclHandler = refuse
    guard.EntityDeclHandler = refuse
    try:
        guard.Parse(artifact.data, True)
        return ET.fromstring(artifact.data)
    except (expat.ExpatError, ET.ParseError) as exc:
        raise CheckError(f"{artifact.path} is not well-formed XML: {clean(exc, 100)}") from exc


def unreadable(missing: Iterable[str], what: str) -> str:
    return f"no {what} report found for: {', '.join(missing)}"
