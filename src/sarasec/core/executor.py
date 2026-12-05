"""Safe subprocess execution (spec section 8).

Fixed argument arrays, no shell, allowlisted binaries, scrubbed environment,
temp workspace outside the target, process-group termination on timeout or
cancellation, and hard output caps.
"""

from __future__ import annotations

import contextlib
import os
import platform
import secrets
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import IO, Literal

from sarasec.core.egress import (
    LOCAL_PORT_VARIABLE,
    TOKEN_VARIABLE,
    EgressBroker,
    EgressReport,
    EgressServer,
)
from sarasec.core.egress_pipe import PipeEgressServer
from sarasec.core.egress_tls import CA_VARIABLES, EgressTLS
from sarasec.core.netgrant import NetworkGrant
from sarasec.core.winappcontainer import AppContainer, disposable_profile
from sarasec.core.winjob import JobObject, WindowsProcess
from sarasec.core.winstage import WindowsBundleCheck, stage_bundle_check
from sarasec.findings.models import SandboxProvenance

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


class _StagingStopped(Exception):
    def __init__(self, status: ExecStatus) -> None:
        super().__init__(status.value)
        self.status = status


@dataclass(frozen=True)
class CommandPolicy:
    """Which binaries may run and where they may be found."""

    allowed_binaries: frozenset[str]
    search_path: str = field(default_factory=lambda: os.environ.get("PATH", os.defpath))
    # Commands run inside an OS sandbox that blocks file writes outside a private workspace
    # (so the target stays read-only) and all network access, except what ``egress`` grants.
    # They are refused when no sandbox is available. Disable only for harmless test commands.
    sandbox: bool = True


@dataclass(frozen=True)
class CommandSpec:
    argv: tuple[str, ...]
    cwd: Path
    timeout_s: float = 60.0
    max_output_bytes: int = 1_000_000
    cpu_seconds: int | None = None
    max_file_bytes: int | None = None
    # A network grant. The command still gets no network of its own: it reaches the granted
    # destinations only through the host's egress broker (see sarasec.core.egress).
    egress: NetworkGrant | None = None
    env_passthrough: tuple[str, ...] = ()
    extra_env: Mapping[str, str] = field(default_factory=dict)
    # The adapter supplies this only after verifying the bundled package digest.
    windows_bundle_check: WindowsBundleCheck | None = None


@dataclass(frozen=True)
class ExecResult:
    status: ExecStatus
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    duration_s: float
    truncated: bool
    detail: str | None = None
    egress: EgressReport | None = None
    sandbox: SandboxProvenance | None = None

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


def find_windows_scanner(name: str, search_path: str, checkout: Path) -> Path | None:
    """Find a Windows executable through explicit, absolute PATH entries."""
    root = checkout.resolve()
    for entry in search_path.split(os.pathsep):
        folder = Path(entry)
        if not folder.is_absolute():
            continue
        candidate = folder / f"{name}.exe"
        if candidate.is_file():
            binary = candidate.resolve()
            if binary.suffix.lower() == ".exe" and not binary.is_relative_to(root):
                return binary
    return None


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
_SYSTEM_PATH = "/usr/bin:/bin"


def _darwin_profile(workspace: str, ports: tuple[int, ...] | None = None) -> str:
    """Seatbelt profile: no writes outside ``workspace`` and no network.

    ``ports`` are the only exception: loopback ports the egress relay and the command's own local
    proxy use. Every other destination, host loopback services and DNS included, is denied.
    """
    rules = ["(version 1)", "(allow default)", "(deny network*)"]
    for port in ports or ():
        rules += [
            f'(allow network-bind (local ip "localhost:{port}"))',
            f'(allow network-inbound (local ip "localhost:{port}"))',
            f'(allow network-outbound (remote ip "localhost:{port}"))',
        ]
    rules += [
        # Unsandboxed helpers (LaunchServices, Apple Events targets) would act on the
        # command's behalf outside the sandbox.
        "(deny appleevent-send)",
        "(deny lsopen)",
        '(deny mach-lookup (global-name "com.apple.coreservices.launchservicesd")'
        ' (global-name "com.apple.coreservices.appleevents"))',
        "(deny file-write*)",
        f'(allow file-write* (subpath "{workspace}") (literal "/dev/null")'
        ' (literal "/dev/dtracehelper") (regex #"^/dev/tty"))',
    ]
    return "".join(rules)


# Classic BPF that makes socket(AF_UNIX, ...) and io_uring_setup fail with EACCES. This closes
# the route to host services through pathname Unix sockets on the read-only host filesystem,
# in every mode. socketpair() stays allowed (no filesystem path).
_SECCOMP_ARCH = {
    "x86_64": (0xC000003E, 41, 425),  # AUDIT_ARCH_X86_64, socket, io_uring_setup
    "amd64": (0xC000003E, 41, 425),
    "aarch64": (0xC00000B7, 198, 425),  # AUDIT_ARCH_AARCH64
    "arm64": (0xC00000B7, 198, 425),
}
_BPF_LD_W_ABS = 0x20
_BPF_JEQ_K = 0x15
_BPF_JSET_K = 0x45
_BPF_RET_K = 0x06
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_EACCES = 0x00050000 | 13
_AF_UNIX = 1
_X32_SYSCALL_BIT = 0x40000000


def seccomp_unix_socket_filter(machine: str | None = None) -> bytes | None:
    """Seccomp-BPF program denying AF_UNIX socket creation, or None on unsupported CPUs."""
    entry = _SECCOMP_ARCH.get((machine or platform.machine()).lower())
    if entry is None:
        return None
    audit_arch, nr_socket, nr_uring = entry
    program = [
        (_BPF_LD_W_ABS, 0, 0, 4),  # 0: arch
        (_BPF_JEQ_K, 0, 8, audit_arch),  # 1: foreign ABI -> deny
        (_BPF_LD_W_ABS, 0, 0, 0),  # 2: syscall number
        (_BPF_JSET_K, 6, 0, _X32_SYSCALL_BIT),  # 3: x32 ABI -> deny
        (_BPF_JEQ_K, 2, 0, nr_socket),  # 4: socket -> inspect domain
        (_BPF_JEQ_K, 4, 0, nr_uring),  # 5: io_uring can open sockets -> deny
        (_BPF_RET_K, 0, 0, _SECCOMP_RET_ALLOW),  # 6
        (_BPF_LD_W_ABS, 0, 0, 16),  # 7: arg0 (domain), low word
        (_BPF_JEQ_K, 1, 0, _AF_UNIX),  # 8: AF_UNIX -> deny
        (_BPF_RET_K, 0, 0, _SECCOMP_RET_ALLOW),  # 9
        (_BPF_RET_K, 0, 0, _SECCOMP_RET_EACCES),  # 10: deny
    ]
    return b"".join(struct.pack("=HBBI", *ins) for ins in program)


def _seccomp_file() -> IO[bytes] | None:
    blob = seccomp_unix_socket_filter()
    if blob is None:
        return None
    handle = tempfile.TemporaryFile()  # noqa: SIM115 - closed by the caller
    handle.write(blob)
    handle.flush()
    handle.seek(0)
    return handle


def _open_seccomp(stack: contextlib.ExitStack) -> int | None:
    if not sys.platform.startswith("linux"):
        return None
    handle = _seccomp_file()
    if handle is None:
        return None
    stack.enter_context(handle)
    return handle.fileno()


def sandbox_wrapper(
    workspace: Path, ports: tuple[int, ...] | None = None, seccomp_fd: int | None = None
) -> tuple[str, ...] | None:
    """Argv prefix that blocks file writes outside ``workspace`` and all network access (except
    loopback ``ports`` on macOS), or None when this host cannot provide it.

    macOS uses sandbox-exec. Linux uses bubblewrap with a read-only view of the whole
    filesystem, a writable private workspace and an empty network namespace, which has its own
    loopback. The Windows AppContainer launcher is handled separately in run_command.
    """
    ws = str(workspace.resolve())
    if sys.platform == "darwin" and Path(_DARWIN_SANDBOX).exists():
        if '"' in ws or "\\" in ws:
            return None
        return (_DARWIN_SANDBOX, "-p", _darwin_profile(ws, ports))
    if sys.platform.startswith("linux"):
        bwrap = shutil.which("bwrap", path=_SYSTEM_PATH)
        # The Unix-socket filter closes the route to host services through pathname sockets.
        if bwrap and seccomp_fd is not None:
            # A private PID namespace: killing bwrap tears down every descendant, and the
            # command cannot signal host processes.
            argv = [bwrap, "--die-with-parent", "--new-session", "--unshare-pid"]
            argv += ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]
            argv += ["--bind", ws, ws, "--seccomp", str(seccomp_fd), "--unshare-net"]
            return (*argv, "--")
    return None


_sandbox_ok = False


def sandbox_available() -> bool:
    """True when a confinement wrapper exists and a trivial command runs inside it.

    Only success is cached: a transient probe failure must not disable confined
    execution for the rest of a long-lived process.
    """
    global _sandbox_ok
    if not _sandbox_ok:
        _sandbox_ok = _probe_sandbox()
    return _sandbox_ok


def egress_support(platform: str | None = None) -> str | None:
    """None when a network grant can be confined to its destinations on this host, else why not.

    Destination limits need a sandbox that leaves the command no network of its own, which
    exists on macOS (sandbox-exec) and Linux (bubblewrap with an empty network namespace).
    Anywhere else the grant is refused rather than left unenforced.
    """
    platform = platform or sys.platform
    if platform == "darwin":
        if not Path(_DARWIN_SANDBOX).exists():
            return f"{_DARWIN_SANDBOX} is missing, so the command cannot be confined"
    elif platform.startswith("linux"):
        if shutil.which("bwrap", path=_SYSTEM_PATH) is None:
            return "bubblewrap (bwrap) is not installed; install it to confine network access"
    elif platform == "win32":
        return (
            "this check has no supported native Windows broker path; run it on macOS or "
            "in a Linux environment with a working bubblewrap sandbox"
        )
    else:
        return (
            f"{platform} has no sandbox that restricts network destinations; network access "
            "for plugins is confined only on macOS and Linux"
        )
    if not sandbox_available():
        return (
            "the sandbox cannot run here (on Linux, unprivileged user namespaces may be disabled); "
            "refusing to grant network access without it"
        )
    return None


def _reserve_loopback_ports(count: int) -> tuple[int, ...]:
    """Free loopback ports for the macOS profile, which names ports and cannot take a range."""
    socks = []
    try:
        for _ in range(count):
            sock = socket.socket()
            socks.append(sock)
            sock.bind(("127.0.0.1", 0))
        return tuple(int(sock.getsockname()[1]) for sock in socks)
    finally:
        for sock in socks:
            sock.close()


def _probe_sandbox() -> bool:
    true = shutil.which("true", path=_SYSTEM_PATH)
    if true is None:
        return False
    with tempfile.TemporaryDirectory(prefix="sarasec-probe-") as tmp:
        with contextlib.ExitStack() as stack:
            fd = _open_seccomp(stack)
            wrapper = sandbox_wrapper(Path(tmp), seccomp_fd=fd)
            if wrapper is None:
                return False
            try:
                done = subprocess.run(  # noqa: S603
                    [*wrapper, true],
                    capture_output=True,
                    timeout=10,
                    check=False,
                    stdin=subprocess.DEVNULL,
                    pass_fds=() if fd is None else (fd,),
                )
            except (OSError, subprocess.SubprocessError):
                return False
    return done.returncode == 0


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


class _ExitWatch:
    """Detect the leader's exit without reaping it.

    An unreaped (zombie) leader keeps its PID, and so the process-group ID, reserved:
    signalling the group cannot reach an unrelated, recycled group. Linux uses
    ``waitid(WNOWAIT)``. macOS has no ``os.waitid`` and uses a kqueue ``NOTE_EXIT`` event.
    Elsewhere ``poll()`` must reap the leader, and the group is then no longer signalled.

    If the macOS watcher cannot be created or breaks mid-run, falling back to ``poll()`` would
    reap the leader and strand its group. Instead the group is killed while the leader is still
    unreaped and ``failed`` is set, so the caller reports the run as not started.
    """

    def __init__(self, proc: subprocess.Popen[bytes] | WindowsProcess) -> None:
        self.proc = proc
        self.failed: str | None = None
        self._done = False
        self._kq: object | None = None
        if sys.platform == "darwin":
            try:
                kq = select.kqueue()
            except OSError as exc:
                self._fail(f"cannot watch the process for exit: {exc.strerror}")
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
                self._done = True  # exited before registration; still unreaped
            except OSError as exc:
                kq.close()
                self._fail(f"cannot watch the process for exit: {exc.strerror}")
            else:
                self._kq = kq

    def _fail(self, detail: str) -> None:
        self.failed = detail
        self.close()
        _kill_stragglers(self)  # the leader is unreaped here, so the group ID is still ours

    @property
    def group_reserved(self) -> bool:
        """Whether the process-group ID provably still belongs to this run."""
        return self.proc.returncode is None  # the leader has not been reaped

    def exited(self) -> bool:
        if self._done or self.proc.returncode is not None:
            return True
        if sys.platform == "win32":
            return self.proc.poll() is not None
        if sys.platform == "darwin":
            if self._kq is not None:
                assert isinstance(self._kq, select.kqueue)
                try:
                    fired = bool(self._kq.control(None, 1, 0))
                except OSError as exc:
                    self._fail(f"lost the process exit watch: {exc.strerror}")
                    return self.proc.poll() is not None
                if fired:
                    self._done = True
                    self.close()
                return self._done
        elif hasattr(os, "waitid"):
            try:
                options = os.WEXITED | os.WNOHANG | os.WNOWAIT
                self._done = os.waitid(os.P_PID, self.proc.pid, options) is not None
                return self._done
            except ChildProcessError:
                pass
        return self.proc.poll() is not None

    def close(self) -> None:
        if sys.platform == "darwin" and isinstance(self._kq, select.kqueue):
            self._kq.close()
        self._kq = None


def _kill_stragglers(watch: _ExitWatch) -> None:
    """SIGKILL whatever is left in the group after the leader exited.

    Only while the leader is unreaped: once it has been reaped its PID and group ID may
    already belong to an unrelated process, so the group is left alone.
    """
    if sys.platform == "win32" or not watch.group_reserved:
        return
    _killpg(watch.proc.pid, hard=True)


def _kill_tree(watch: _ExitWatch, job: JobObject | None = None) -> None:
    proc = watch.proc
    if sys.platform == "win32":
        assert job is not None
        job.close()  # Kill descendants before waiting for their inherited pipes.
        return
    if watch.exited():
        _kill_stragglers(watch)
        return
    _killpg(proc.pid, hard=False)
    deadline = time.monotonic() + KILL_GRACE_S
    while time.monotonic() < deadline and not watch.exited():
        time.sleep(POLL_INTERVAL_S)
    _kill_stragglers(watch)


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


def require_platform_sandbox(policy: CommandPolicy, *, windows_bundle: bool = False) -> None:
    """Report the native Windows limitation before checking for scanner tools."""
    if policy.sandbox and IS_WINDOWS and not windows_bundle:
        raise ExecError(
            "cannot confine the command on native Windows; refusing to run. "
            "Run the scan on macOS or in a Linux environment with a working bubblewrap sandbox."
        )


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
    bundle = spec.windows_bundle_check if policy.sandbox and IS_WINDOWS else None
    require_platform_sandbox(policy, windows_bundle=bundle is not None)
    cwd = spec.cwd.resolve()
    if not cwd.is_dir():
        raise ExecError(f"working directory does not exist: {cwd}")
    staged_tool: tuple[str, Path] | None = None
    command: list[str] = []
    if bundle is None:
        command = [resolve_binary(spec.argv[0], policy, cwd), *spec.argv[1:]]
    elif tool := {
        "containers_iac": "trivy",
        "ruff": "ruff",
        "secrets": "trufflehog",
    }.get(bundle.check_id):
        binary = find_windows_scanner(tool, policy.search_path, cwd)
        if binary is None:
            raise ExecError(f"{tool}.exe not found on the trusted search path")
        staged_tool = (tool, binary)

    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="sarasec-run-") as tmp, contextlib.ExitStack() as stack:
        workspace = Path(tmp)
        if cwd == workspace.resolve() or cwd in workspace.resolve().parents:
            raise ExecError("workspace must be outside the target checkout")
        pass_fds: tuple[int, ...] = ()
        server: EgressServer | None = None
        pipe_server: PipeEgressServer | None = None
        ports: tuple[int, ...] | None = None
        extra_env: dict[str, str] = {}
        if spec.egress is not None and not policy.sandbox:
            raise ExecError("network access is granted only to commands that run in the sandbox")
        if spec.egress is not None and bundle is not None:
            try:
                pipe_server = PipeEgressServer(spec.egress)
            except (OSError, ValueError) as exc:
                raise ExecError(f"cannot prepare the Windows egress broker: {exc}") from exc
            stack.callback(pipe_server.close)
        elif spec.egress is not None:
            problem = egress_support()
            if problem is not None:
                raise ExecError(f"cannot confine network access ({problem}); refusing to run it")
            token = secrets.token_urlsafe(24)
            tls = EgressTLS(entry.split(":", 1)[0].lower() for entry in spec.egress.hosts)
            ca_path = workspace / "egress-ca.pem"
            ca_path.write_bytes(tls.ca_pem)
            extra_env.update({name: str(ca_path) for name in CA_VARIABLES})
            server = EgressServer(EgressBroker(spec.egress, token=token, tls=tls))
            stack.callback(server.close)
            extra_env[TOKEN_VARIABLE] = token
            if sys.platform == "darwin":
                ports = _reserve_loopback_ports(2)  # the relay's, and the command's own proxy
                extra_env[LOCAL_PORT_VARIABLE] = str(ports[1])
            relay = Path(__file__).with_name("egress_relay.py")
            relay_port = ports[0] if ports else 0
            command = [
                sys.executable,
                "-I",
                str(relay),
                str(server.child_fd),
                str(relay_port),
                "--",
                *command,
            ]
            pass_fds = (server.child_fd,)
        argv = command
        backend: Literal["appcontainer", "bubblewrap", "sandbox-exec"] | None = None
        if policy.sandbox and bundle is None:
            wrapper = None
            if sandbox_available():
                fd = _open_seccomp(stack)
                wrapper = sandbox_wrapper(workspace, ports, seccomp_fd=fd)
                pass_fds = (*pass_fds, *(() if fd is None else (fd,)))
            if wrapper is None:
                raise ExecError(
                    "cannot confine the command (read-only target, offline) on this platform;"
                    " refusing to run it"
                )
            argv = [*wrapper, *command]
            backend = "sandbox-exec" if sys.platform == "darwin" else "bubblewrap"
        profile: AppContainer | None = None
        if bundle is not None:
            original_checkout = cwd
            try:
                local_appdata = Path(os.environ["LOCALAPPDATA"]).resolve(strict=True)
                if local_appdata.is_relative_to(cwd):
                    raise OSError("the checkout contains the Windows profile storage")
                if spec.cpu_seconds is not None or spec.max_file_bytes is not None:
                    raise OSError(
                        "the Windows bundle sandbox does not support these resource limits"
                    )

                def check_staging() -> None:
                    if cancel is not None and cancel.is_set():
                        raise _StagingStopped(ExecStatus.CANCELLED)
                    if time.monotonic() >= start + spec.timeout_s:
                        raise _StagingStopped(ExecStatus.TIMEOUT)

                check_staging()
                profile = stack.enter_context(disposable_profile())
                cwd, argv = stage_bundle_check(
                    cwd,
                    bundle,
                    staged_tool,
                    workspace / "inputs",
                    profile,
                    check_staging,
                )
                check_staging()
            except _StagingStopped as exc:
                return ExecResult(exc.status, None, b"", b"", time.monotonic() - start, False)
            except (OSError, KeyError, AttributeError) as exc:
                raise ExecError(f"cannot prepare native Windows bundle sandbox: {exc}") from exc
            env = build_env(spec, policy, profile.workspace)
            runtime = Path(argv[0]).parent
            env.update(
                {
                    "PATH": str(runtime),
                    "LOCALAPPDATA": str(local_appdata),
                    "SARASEC_ORIGINAL_CHECKOUT": str(original_checkout),
                }
            )
            if staged_tool is not None:
                tool, _ = staged_tool
                env[f"SARASEC_WINDOWS_{tool.upper()}"] = str(runtime / f"{tool}.exe")
            if bundle.check_id == "mypy":
                env["SARASEC_WINDOWS_MYPY"] = "1"
        else:
            env = build_env(spec, policy, workspace)
        env.update(extra_env)
        proc: subprocess.Popen[bytes] | WindowsProcess
        job: JobObject | None = None
        try:
            if sys.platform == "win32":
                job = JobObject(pipe_server)
                stack.callback(job.close)
                proc = job.start(
                    argv,
                    cwd,
                    env,
                    stack,
                    appcontainer_sid=profile.sid if profile is not None else None,
                    _registry_read=profile is not None,
                )
            else:
                proc = subprocess.Popen(  # noqa: S603
                    argv,
                    cwd=cwd,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    shell=False,
                    pass_fds=pass_fds,
                    start_new_session=True,
                    preexec_fn=(
                        (lambda: _limits(spec))
                        if spec.cpu_seconds is not None or spec.max_file_bytes is not None
                        else None
                    ),
                )
        except OSError as exc:
            return ExecResult(
                ExecStatus.FAILED_TO_START,
                None,
                b"",
                b"",
                time.monotonic() - start,
                False,
                exc.strerror or str(exc),
            )

        if server is not None:
            server.release_child_end()
            server.start()
        watch = _ExitWatch(proc)
        stack.callback(watch.close)
        if watch.failed is not None:
            with contextlib.suppress(Exception):
                proc.wait(timeout=KILL_GRACE_S)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    with contextlib.suppress(Exception):
                        stream.close()
            return ExecResult(
                ExecStatus.FAILED_TO_START,
                None,
                b"",
                b"",
                time.monotonic() - start,
                False,
                watch.failed,
            )
        out, err = _Capture(spec.max_output_bytes), _Capture(spec.max_output_bytes)
        threads = [
            threading.Thread(target=out.feed, args=(proc.stdout,), daemon=True),
            threading.Thread(target=err.feed, args=(proc.stderr,), daemon=True),
        ]
        for t in threads:
            t.start()

        status = ExecStatus.COMPLETED
        pipe_report = None
        deadline = start + spec.timeout_s
        try:
            while not watch.exited():
                if watch.failed is not None:
                    break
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
            if watch.failed is not None and status is ExecStatus.COMPLETED:
                status = ExecStatus.FAILED_TO_START  # the group was killed; the run is not valid
        except BaseException:
            _kill_tree(watch, job)
            raise
        finally:
            if sys.platform == "win32":
                _kill_tree(watch, job)  # also reaps descendants after a normal exit
            elif status is not ExecStatus.COMPLETED or not watch.exited():
                _kill_tree(watch)
            else:
                _kill_stragglers(watch)
            with contextlib.suppress(Exception):
                proc.wait(timeout=KILL_GRACE_S)
            if pipe_server is not None:
                pipe_report = pipe_server.close()
            for t in threads:
                t.join(timeout=KILL_GRACE_S)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    with contextlib.suppress(Exception):
                        stream.close()
        truncated = out.exceeded.is_set() or err.exceeded.is_set()
        if status is ExecStatus.COMPLETED and truncated:
            status = ExecStatus.OUTPUT_LIMIT
        if profile is not None:
            backend = "appcontainer"
        sandbox = (
            SandboxProvenance(
                backend=backend, network="brokered" if server or pipe_server else "denied"
            )
            if backend and status is ExecStatus.COMPLETED and proc.returncode == 0
            else None
        )
        return ExecResult(
            status,
            proc.returncode if status is ExecStatus.COMPLETED else None,
            out.value(),
            err.value(),
            time.monotonic() - start,
            truncated,
            watch.failed,
            server.close() if server is not None else pipe_report,
            sandbox=sandbox,
        )


def argv_of(*parts: str | Sequence[str]) -> tuple[str, ...]:
    flat: list[str] = []
    for p in parts:
        flat.extend([p] if isinstance(p, str) else list(p))
    return tuple(flat)
