from __future__ import annotations

import errno
import os
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from sarasec.core import executor
from sarasec.core.executor import (
    CommandPolicy,
    CommandSpec,
    ExecError,
    ExecStatus,
    run_command,
    safe_path_arg,
)
from sarasec.core.netgrant import NetworkGrant

PY = Path(sys.executable).resolve()
GRANT = NetworkGrant(("isolated_test",), ("127.0.0.1:1",), 5, 60, 1)
POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="POSIX behavior")


@pytest.fixture
def policy() -> CommandPolicy:
    return CommandPolicy(
        allowed_binaries=frozenset({PY.name}), search_path=str(PY.parent), sandbox=False
    )


@pytest.fixture
def target(tmp_path: Path) -> Path:
    t = tmp_path / "target"
    t.mkdir()
    return t


def py(target: Path, code: str, **kw: object) -> CommandSpec:
    return CommandSpec((PY.name, "-c", code), target, **kw)  # type: ignore[arg-type]


def test_success_captures_output(policy: CommandPolicy, target: Path) -> None:
    r = run_command(py(target, "print('hi')"), policy)
    assert r.ok and r.stdout.strip() == b"hi"


def test_nonzero_exit_is_completed_not_ok(policy: CommandPolicy, target: Path) -> None:
    r = run_command(py(target, "import sys; sys.exit(3)"), policy)
    assert r.status is ExecStatus.COMPLETED and r.exit_code == 3 and not r.ok


def test_timeout_kills_process(policy: CommandPolicy, target: Path) -> None:
    t0 = time.monotonic()
    r = run_command(py(target, "import time; time.sleep(30)", timeout_s=0.5), policy)
    assert r.status is ExecStatus.TIMEOUT and r.exit_code is None
    assert time.monotonic() - t0 < 10


def test_cancellation(policy: CommandPolicy, target: Path) -> None:
    cancel = threading.Event()
    threading.Timer(0.3, cancel.set).start()
    r = run_command(py(target, "import time; time.sleep(30)", timeout_s=30), policy, cancel)
    assert r.status is ExecStatus.CANCELLED


def test_output_cap_stops_runaway_output(policy: CommandPolicy, target: Path) -> None:
    code = "import sys\nwhile True: sys.stdout.write('x'*65536)"
    r = run_command(py(target, code, max_output_bytes=100_000, timeout_s=20), policy)
    assert r.status is ExecStatus.OUTPUT_LIMIT and r.truncated
    assert len(r.stdout) <= 100_000


@POSIX_ONLY
def test_posix_child_inherits_cpu_and_file_size_limits(policy: CommandPolicy, target: Path) -> None:
    code = """\
import errno
import os
import resource
import signal
from pathlib import Path

assert resource.getrlimit(resource.RLIMIT_CPU) == (10, 10)
assert resource.getrlimit(resource.RLIMIT_FSIZE) == (4096, 4096)
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
file = Path(os.environ["TMPDIR"]) / "bounded-output"
with file.open("wb", buffering=0) as writer:
    assert writer.write(b"a" * 4096) == 4096
    try:
        writer.write(b"b")
    except OSError as exc:
        assert exc.errno == errno.EFBIG
    else:
        raise AssertionError("child wrote past the file size limit")
assert file.stat().st_size == 4096
"""
    result = run_command(py(target, code, cpu_seconds=10, max_file_bytes=4096), policy)
    assert result.ok, result.stderr.decode(errors="replace")


@POSIX_ONLY
def test_process_group_is_killed_including_children(policy: CommandPolicy, target: Path) -> None:
    marker = target.parent / "alive"
    code = (
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', \"import time,pathlib; time.sleep(2); "
        f"pathlib.Path(r'{marker}').write_text('x')\"])\n"
        "time.sleep(30)"
    )
    r = run_command(py(target, code, timeout_s=0.5), policy)
    assert r.status is ExecStatus.TIMEOUT
    time.sleep(3)
    assert not marker.exists()


def test_environment_is_scrubbed(
    policy: CommandPolicy, target: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "leak-me")
    monkeypatch.setenv("HTTPS_PROXY", "http://evil")
    r = run_command(py(target, "import os; print(sorted(os.environ))"), policy)
    names = r.stdout.decode()
    assert "AWS_SECRET_ACCESS_KEY" not in names and "PROXY" not in names.upper()


def test_proxy_passthrough_is_refused(policy: CommandPolicy, target: Path) -> None:
    with pytest.raises(ExecError):
        run_command(py(target, "pass", env_passthrough=("HTTPS_PROXY",)), policy)
    with pytest.raises(ExecError):
        run_command(py(target, "pass", extra_env={"http_proxy": "x"}), policy)


def test_explicit_passthrough_works(
    policy: CommandPolicy, target: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SARASEC_TEST_VAR", "yes")
    r = run_command(
        py(
            target,
            "import os; print(os.environ.get('SARASEC_TEST_VAR'))",
            env_passthrough=("SARASEC_TEST_VAR",),
        ),
        policy,
    )
    assert r.stdout.strip() == b"yes"


def test_home_and_tmp_are_outside_target(policy: CommandPolicy, target: Path) -> None:
    code = "import os; print(os.environ['HOME']); print(os.environ['TMPDIR'])"
    lines = run_command(py(target, code), policy).stdout.decode().split()
    for line in lines:
        assert str(target) not in line
    assert not any(target.iterdir())


@pytest.mark.parametrize("name", ["rm", "sh", "../python", "/bin/sh", "a/b", "", "py\\thon"])
def test_non_allowlisted_or_path_binaries_refused(
    policy: CommandPolicy, target: Path, name: str
) -> None:
    with pytest.raises(ExecError):
        run_command(CommandSpec((name, "x"), target), policy)


def test_shell_metacharacters_are_inert(policy: CommandPolicy, target: Path) -> None:
    hostile = "a; touch pwned && $(touch pwned2) | `id` > out"
    spec = CommandSpec((PY.name, "-c", "import sys; print(sys.argv[1])", hostile), target)
    r = run_command(spec, policy)
    assert r.stdout.decode().strip() == hostile
    assert not (target / "pwned").exists() and not (target / "pwned2").exists()


def test_nul_in_argv_refused(policy: CommandPolicy, target: Path) -> None:
    with pytest.raises(ExecError):
        run_command(CommandSpec((PY.name, "a\x00b"), target), policy)


def test_safe_path_arg() -> None:
    assert safe_path_arg("-rf") == "./-rf"
    assert safe_path_arg("src/a.py") == "src/a.py"
    with pytest.raises(ExecError):
        safe_path_arg("a\x00")


@POSIX_ONLY
def test_binary_inside_target_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "t"
    (target / "bin").mkdir(parents=True)
    fake = target / "bin" / "ruff"
    fake.write_text("#!/bin/sh\necho pwned\n")
    fake.chmod(0o755)
    policy = CommandPolicy(frozenset({"ruff"}), search_path=str(target / "bin"))
    with pytest.raises(ExecError):
        run_command(CommandSpec(("ruff",), target), policy)


def test_windows_scanner_lookup_requires_an_explicit_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout, ambient, trusted = (tmp_path / name for name in ("checkout", "ambient", "trusted"))
    for directory in (checkout, ambient, trusted):
        directory.mkdir()
        (directory / "trufflehog.exe").touch()
    monkeypatch.chdir(ambient)
    path = os.pathsep.join((".", str(checkout), str(trusted)))
    assert (
        executor.find_windows_scanner("trufflehog", path, checkout)
        == (trusted / "trufflehog.exe").resolve()
    )
    assert executor.find_windows_scanner("trufflehog", str(checkout), checkout) is None


def test_missing_cwd_and_missing_binary(policy: CommandPolicy, tmp_path: Path) -> None:
    with pytest.raises(ExecError):
        run_command(CommandSpec((PY.name,), tmp_path / "nope"), policy)
    empty = CommandPolicy(frozenset({"definitely-not-installed"}), search_path=str(tmp_path))
    with pytest.raises(ExecError):
        run_command(CommandSpec(("definitely-not-installed",), tmp_path), empty)


def test_exec_failure_is_failed_to_start(target: Path) -> None:
    bad = target.parent / "bin"
    bad.mkdir()
    name = "tool.exe" if sys.platform == "win32" else "tool"
    exe = bad / name
    exe.write_text("not executable")
    exe.chmod(0o755)
    pol = CommandPolicy(frozenset({name}), search_path=str(bad), sandbox=False)
    r = run_command(CommandSpec((name,), target), pol)
    assert r.status is ExecStatus.FAILED_TO_START and not r.ok


CONNECT = (
    "import socket, sys\n"
    "try:\n"
    "    socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=3).close()\n"
    "except OSError:\n"
    "    sys.exit(7)\n"
)


@pytest.fixture
def listener() -> Iterator[int]:
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        yield int(srv.getsockname()[1])


def connect_spec(target: Path, port: int, **kw: object) -> CommandSpec:
    return CommandSpec((PY.name, "-c", CONNECT, str(port)), target, **kw)  # type: ignore[arg-type]


def test_execution_is_refused_when_no_sandbox_exists(
    target: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(executor, "sandbox_available", lambda: False)
    pol = CommandPolicy(frozenset({PY.name}), search_path=str(PY.parent))
    with pytest.raises(ExecError, match="refusing"):
        run_command(py(target, "print(1)"), pol)
    with pytest.raises(ExecError, match="refusing"):
        run_command(py(target, "print(1)", egress=GRANT), pol)


@pytest.mark.parametrize("grant", [None, GRANT], ids=["offline", "network-grant"])
def test_native_windows_refuses_before_looking_up_a_scanner(
    target: Path,
    monkeypatch: pytest.MonkeyPatch,
    grant: NetworkGrant | None,
) -> None:
    monkeypatch.setattr(executor, "IS_WINDOWS", True)

    def unexpected(*_args: object) -> str:
        pytest.fail("native Windows must refuse before resolving the scanner")

    monkeypatch.setattr(executor, "resolve_binary", unexpected)
    spec = CommandSpec(("example-scanner",), target, egress=grant)
    with pytest.raises(ExecError, match=r"native Windows.*refusing.*bubblewrap"):
        run_command(spec, CommandPolicy(frozenset({"example-scanner"})))


needs_sandbox = pytest.mark.skipif(
    not executor.sandbox_available(), reason="no sandbox on this host"
)


@needs_sandbox
@pytest.mark.security_integration
def test_direct_connections_are_blocked_with_or_without_a_network_grant(
    target: Path, listener: int
) -> None:
    pol = CommandPolicy(frozenset({PY.name}), search_path=str(PY.parent))
    for kw in (
        {},
        {"egress": NetworkGrant(("isolated_test",), (f"127.0.0.1:{listener}",), 5, 60, 1)},
    ):
        blocked = run_command(connect_spec(target, listener, **kw), pol)
        assert blocked.status is ExecStatus.COMPLETED
        assert blocked.exit_code == 7, (
            "even the granted destination is reachable only via the broker"
        )


def test_a_network_grant_needs_the_sandbox(target: Path) -> None:
    pol = CommandPolicy(frozenset({PY.name}), search_path=str(PY.parent), sandbox=False)
    with pytest.raises(ExecError, match="only to commands that run in the sandbox"):
        run_command(py(target, "print(1)", egress=GRANT), pol)


GRANDCHILD = (
    "import sys, time\n"
    "while True:\n"
    "    open(sys.argv[1], 'w').write(str(time.monotonic_ns()))\n"
    "    time.sleep(0.05)\n"
)


def test_descendants_do_not_survive_a_normal_parent_exit(
    policy: CommandPolicy, target: Path, tmp_path: Path
) -> None:
    beat = tmp_path / "beat.txt"
    parent = (
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', {GRANDCHILD!r}, {str(beat)!r}])\n"
        "time.sleep(1)\n"
    )
    r = run_command(py(target, parent, timeout_s=20), policy)
    assert r.status is ExecStatus.COMPLETED
    assert beat.exists()
    time.sleep(0.3)
    first = beat.read_text()
    time.sleep(0.5)
    assert beat.read_text() == first, "grandchild kept running after the command finished"


WRITE = (
    "import os, sys\n"
    "def attempt(path):\n"
    "    try:\n"
    "        open(path, 'w').write('x')\n"
    "        return 'wrote'\n"
    "    except OSError:\n"
    "        return 'denied'\n"
    "print(attempt(os.path.join(os.getcwd(), 'injected.txt')),"
    " attempt(os.path.join(os.environ['HOME'], 'scratch.txt')),"
    " attempt(sys.argv[1]))\n"
)


@needs_sandbox
@pytest.mark.security_integration
def test_target_is_read_only_but_the_private_workspace_is_writable(
    target: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.txt"
    pol = CommandPolicy(frozenset({PY.name}), search_path=str(PY.parent))
    spec = CommandSpec((PY.name, "-c", WRITE, str(outside)), target, egress=GRANT)
    r = run_command(spec, pol)
    assert r.stdout.decode().split() == ["denied", "wrote", "denied"], r.stderr
    assert not (target / "injected.txt").exists()
    assert not outside.exists()


UNIX_CONNECT = (
    "import socket, sys\n"
    "try:\n"
    "    c = socket.socket(socket.AF_UNIX)\n"
    "    c.connect(sys.argv[1])\n"
    "    print(c.recv(16).decode())\n"
    "except OSError:\n"
    "    print('denied')\n"
)


@needs_sandbox
@pytest.mark.security_integration
def test_host_unix_sockets_are_unreachable_with_or_without_network(target: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("Unix sockets are not available on Windows")
    sock_dir = Path(tempfile.mkdtemp(prefix="sarasec-sock-", dir="/tmp"))
    path = sock_dir / "s"
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    server.listen(4)

    def serve() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            conn.sendall(b"reached")
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    try:
        pol = CommandPolicy(frozenset({PY.name}), search_path=str(PY.parent))
        spec = CommandSpec((PY.name, "-c", UNIX_CONNECT, str(path)), target)
        blocked = run_command(spec, pol)
        assert blocked.stdout.decode().strip() == "denied", blocked.stderr
        open_spec = CommandSpec((PY.name, "-c", UNIX_CONNECT, str(path)), target, egress=GRANT)
        networked = run_command(open_spec, pol)
        assert networked.stdout.decode().strip() == "denied", networked.stderr
    finally:
        server.close()
        shutil.rmtree(sock_dir, ignore_errors=True)


def test_seccomp_filter_is_well_formed() -> None:
    assert executor.seccomp_unix_socket_filter("x86_64")
    assert executor.seccomp_unix_socket_filter("aarch64")
    assert executor.seccomp_unix_socket_filter("riscv64") is None
    blob = executor.seccomp_unix_socket_filter("x86_64")
    assert blob is not None and len(blob) % 8 == 0


def test_darwin_profile_blocks_out_of_sandbox_helpers() -> None:
    for ports in (None, (4000, 4001)):
        profile = executor._darwin_profile("/ws", ports)
        assert "(deny appleevent-send)" in profile
        assert "(deny lsopen)" in profile
        assert "com.apple.coreservices.launchservicesd" in profile
        assert "(deny network*)" in profile


def test_darwin_profile_opens_only_the_named_loopback_ports() -> None:
    closed = executor._darwin_profile("/ws", None)
    assert "network-outbound" not in closed and "mDNSResponder" not in closed
    profile = executor._darwin_profile("/ws", (4000, 4001))
    for port in (4000, 4001):
        assert f'(allow network-outbound (remote ip "localhost:{port}"))' in profile
        assert f'(allow network-bind (local ip "localhost:{port}"))' in profile
    assert profile.count("(allow network-outbound") == 2
    assert profile.index("(deny network*)") < profile.index("(allow network-outbound")


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS sandbox")
@needs_sandbox
def test_sandboxed_command_cannot_send_apple_events(target: Path) -> None:
    osa = "osascript"
    pol = CommandPolicy(frozenset({osa}), search_path="/usr/bin")
    spec = CommandSpec(
        (osa, "-e", 'tell application "Finder" to get count of windows'), target, timeout_s=20
    )
    r = run_command(spec, pol)
    assert r.exit_code != 0
    assert b"-54" in r.stderr or b"-1743" in r.stderr, r.stderr


def test_a_failed_sandbox_probe_is_not_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    results = iter([False, True])
    monkeypatch.setattr(executor, "_sandbox_ok", False)
    monkeypatch.setattr(executor, "_probe_sandbox", lambda: next(results))
    assert executor.sandbox_available() is False
    assert executor.sandbox_available() is True
    assert executor.sandbox_available() is True  # success is cached; no third probe


ESCAPER = (
    "import os, subprocess, sys, time\n"
    "subprocess.Popen([sys.executable, '-c',"
    " 'import os, time; os.setsid(); time.sleep(30)', sys.argv[1]])\n"
    "time.sleep(300)\n"
)


def _processes_with(marker: str) -> list[int]:
    found = []
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                cmdline = (entry / "cmdline").read_bytes()
            except OSError:
                continue
            if marker.encode() in cmdline:
                found.append(int(entry.name))
    return found


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux PID namespace")
@needs_sandbox
@pytest.mark.security_integration
def test_detached_grandchild_dies_with_a_timed_out_command(target: Path) -> None:
    marker = f"sarasec-escape-{os.getpid()}-{time.monotonic_ns()}"
    pol = CommandPolicy(frozenset({PY.name}), search_path=str(PY.parent))
    r = run_command(CommandSpec((PY.name, "-c", ESCAPER, marker), target, timeout_s=1.5), pol)
    assert r.status is ExecStatus.TIMEOUT
    assert r.duration_s < 10, "run_command waited on a detached grandchild"
    deadline = time.monotonic() + 3
    while _processes_with(marker) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _processes_with(marker), "a setsid() grandchild survived the timeout"


def _wait_until(predicate: Callable[[], bool], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def test_exit_is_detected_without_reaping_the_leader() -> None:
    if sys.platform == "win32":
        pytest.skip("process groups are POSIX-only")
    proc = subprocess.Popen([sys.executable, "-c", "pass"])  # noqa: S603
    watch = executor._ExitWatch(proc)
    try:
        assert _wait_until(watch.exited)
        assert proc.returncode is None, "exit detection must not reap the leader"
        assert watch.group_reserved
        os.kill(proc.pid, 0)  # the zombie still holds its PID, so the group ID is reserved
    finally:
        watch.close()
        proc.wait()
    assert not watch.group_reserved


def test_exit_before_the_watch_starts_is_still_detected_unreaped() -> None:
    if sys.platform == "win32":
        pytest.skip("process groups are POSIX-only")
    proc = subprocess.Popen([sys.executable, "-c", "pass"])  # noqa: S603
    time.sleep(0.5)  # let it exit; nothing has reaped it
    watch = executor._ExitWatch(proc)
    try:
        assert watch.exited()
        assert proc.returncode is None
    finally:
        watch.close()
        proc.wait()


def test_stragglers_are_signalled_only_while_the_leader_is_unreaped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if sys.platform == "win32":
        pytest.skip("process groups are POSIX-only")
    sent: list[tuple[int, int]] = []
    proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)  # noqa: S603
    watch = executor._ExitWatch(proc)
    try:
        assert _wait_until(watch.exited)
        monkeypatch.setattr("os.killpg", lambda pid, sig: sent.append((pid, sig)))
        executor._kill_stragglers(watch)
        assert sent == [(proc.pid, signal.SIGKILL)]
        proc.wait()  # reaped: the PID and group ID may now be reused
        sent.clear()
        executor._kill_stragglers(watch)
        assert sent == [], "a reaped leader's group must never be signalled"
    finally:
        watch.close()
        proc.poll()


def test_fallback_that_must_reap_never_signals_the_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if sys.platform == "win32":
        pytest.skip("process groups are POSIX-only")
    sent: list[tuple[int, int]] = []
    proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)  # noqa: S603
    watch = executor._ExitWatch(proc)
    watch.close()  # no kqueue
    monkeypatch.delattr("os.waitid", raising=False)  # and no waitid
    monkeypatch.setattr("sys.platform", "unknown-unix")
    assert _wait_until(watch.exited)
    assert proc.returncode is not None, "without a non-reaping wait the leader is reaped"
    monkeypatch.setattr("os.killpg", lambda pid, sig: sent.append((pid, sig)))
    executor._kill_stragglers(watch)
    assert sent == []


GROUP_SPAWNER = (
    "import subprocess, sys, time\n"
    "subprocess.Popen([sys.executable, '-c',"
    " 'import os, sys, time; open(sys.argv[1], \"w\").write(str(os.getpid())); time.sleep(60)',"
    " sys.argv[1]])\n"
    "time.sleep(60)\n"
)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    stat = Path(f"/proc/{pid}/stat")
    if stat.exists():
        return stat.read_text().rpartition(")")[2].split()[0] != "Z"
    return True


def _fake_kqueue(
    monkeypatch: pytest.MonkeyPatch, fail_at: str, before_failing: Callable[[], object]
) -> None:
    """Make ``_ExitWatch`` take its macOS path with a kqueue that fails at ``fail_at``.

    ``fail_at`` is ``create``, ``register`` or ``poll``; ``before_failing`` runs first so the
    test can wait until the command has spawned its descendants.
    """

    def boom() -> OSError:
        before_failing()
        return OSError(errno.EMFILE, os.strerror(errno.EMFILE))

    class FakeKqueue:
        def __init__(self) -> None:
            if fail_at == "create":
                raise boom()

        def control(self, events: object, max_events: int, timeout: float) -> list[object]:
            if (fail_at == "register") == (events is not None) and fail_at != "create":
                raise boom()
            return []

        def close(self) -> None:
            pass

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(select, "kqueue", FakeKqueue, raising=False)
    monkeypatch.setattr(select, "kevent", lambda *a, **k: object(), raising=False)
    for name in ("KQ_FILTER_PROC", "KQ_EV_ADD", "KQ_EV_ONESHOT", "KQ_NOTE_EXIT"):
        monkeypatch.setattr(select, name, 0, raising=False)


@POSIX_ONLY
@pytest.mark.parametrize("fail_at", ["create", "register", "poll"])
def test_a_broken_exit_watch_kills_the_group_and_reports_not_started(
    fail_at: str,
    monkeypatch: pytest.MonkeyPatch,
    policy: CommandPolicy,
    target: Path,
    tmp_path: Path,
) -> None:
    pidfile = tmp_path / "grandchild.pid"

    def grandchild_is_up() -> bool:
        return _wait_until(lambda: pidfile.exists() and bool(pidfile.read_text()), 15)

    _fake_kqueue(monkeypatch, fail_at, grandchild_is_up)
    spec = CommandSpec((PY.name, "-c", GROUP_SPAWNER, str(pidfile)), target, timeout_s=30)
    r = run_command(spec, policy)
    assert r.status is ExecStatus.FAILED_TO_START
    assert r.exit_code is None and r.detail
    assert pidfile.exists() and pidfile.read_text(), "the grandchild never started"
    pid = int(pidfile.read_text())
    assert _wait_until(lambda: not _alive(pid)), "a group member survived the watcher failure"


def test_unsupported_platforms_fail_closed_with_an_actionable_message() -> None:
    message = executor.egress_support("win32")
    assert message is not None and "macOS" in message and "Linux" in message


@pytest.mark.skipif(sys.platform != "win32", reason="Windows environment block")
def test_windows_job_preserves_native_environment_name_semantics() -> None:
    from sarasec.core import winjob

    block = getattr(winjob, "_environment_block")  # noqa: B009
    result = block({"Path": "old", "PATH": "new", "=C:": r"C:\work", "ß": "one", "SS": "two"})
    assert set(result.split("\0")) == {"", "PATH=new", r"=C:=C:\work", "ß=one", "SS=two"}
    with pytest.raises(OSError, match="invalid Windows environment"):
        block({"PATH": "a\0OTHER=b"})


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object startup")
def test_windows_refuses_launch_if_job_list_cannot_be_set(
    policy: CommandPolicy, target: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sarasec.core import winjob

    kernel = getattr(winjob, "_k32")  # noqa: B009
    update = kernel.UpdateProcThreadAttribute

    def refuse_job_list(*args: Any) -> int:
        if args[2] == 0x0002000D:
            return 0
        return int(update(*args))

    def unexpected_launch(*_args: Any, **_kwargs: Any) -> Any:
        pytest.fail("command launch must not be attempted without a job attribute")

    monkeypatch.setattr(kernel, "UpdateProcThreadAttribute", refuse_job_list)
    monkeypatch.setattr(kernel, "CreateProcessW", unexpected_launch)
    monkeypatch.setattr(subprocess, "Popen", unexpected_launch)
    marker = target / "unexpected"
    result = run_command(
        py(target, f"from pathlib import Path; Path({str(marker)!r}).touch()"), policy
    )
    assert result.status is ExecStatus.FAILED_TO_START and "set job list" in (result.detail or "")
    assert not marker.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows detached process")
@pytest.mark.parametrize(
    "status", [ExecStatus.TIMEOUT, ExecStatus.CANCELLED, ExecStatus.OUTPUT_LIMIT]
)
def test_windows_detached_child_stops_with_the_job(
    policy: CommandPolicy, target: Path, status: ExecStatus
) -> None:
    heartbeat = target / "heartbeat"
    child = (
        "import pathlib, time\n"
        f"path = pathlib.Path({str(heartbeat)!r})\n"
        "deadline = time.monotonic() + 15\n"
        "while time.monotonic() < deadline:\n"
        "    with path.open('ab') as stream: stream.write(b'x')\n"
        "    time.sleep(0.03)\n"
    )
    parent = (
        "import pathlib, subprocess, sys, time\n"
        "subprocess.Popen([sys.executable, '-c', "
        f"{child!r}], creationflags=subprocess.DETACHED_PROCESS)\n"
        f"while not pathlib.Path({str(heartbeat)!r}).exists(): time.sleep(0.02)\n"
    )
    parent += (
        "while True: print('x' * 2000, flush=True)\n"
        if status is ExecStatus.OUTPUT_LIMIT
        else "time.sleep(30)\n"
    )
    cancel = threading.Event()

    def cancel_once_started() -> None:
        deadline = time.monotonic() + 8
        while not heartbeat.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        cancel.set()

    if status is ExecStatus.CANCELLED:
        threading.Thread(target=cancel_once_started, daemon=True).start()
    # Leave time for two Python processes to start on a loaded Windows runner.
    # The child heartbeats for 15 seconds, so it is still active at the 10-second deadline.
    result = run_command(
        py(target, parent, timeout_s=10, max_output_bytes=4096),
        policy,
        cancel=cancel,
    )
    assert result.status is status, result
    assert heartbeat.exists()
    size = heartbeat.stat().st_size
    time.sleep(0.25)
    assert heartbeat.stat().st_size == size, "detached descendant survived cleanup"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object startup")
def test_windows_job_reaps_child_when_host_dies_at_startup(target: Path) -> None:
    heartbeat = target / "heartbeat"
    payload = (
        "import pathlib, time\n"
        f"path = pathlib.Path({str(heartbeat)!r})\n"
        "deadline = time.monotonic() + 10\n"
        "while time.monotonic() < deadline:\n"
        "    with path.open('ab') as stream: stream.write(b'x')\n"
        "    time.sleep(0.03)\n"
    )
    # Exit immediately after the real CreateProcessW call, before the launcher
    # returns a process wrapper or can do any post-creation work.
    host = f"""
import os, pathlib, sys, time
from contextlib import ExitStack
from sarasec.core import winjob
path = pathlib.Path({str(heartbeat)!r})
create = winjob._k32.CreateProcessW

def die_after_creation(*args):
    if not create(*args):
        return 0
    deadline = time.monotonic() + 5
    while not path.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    os._exit(27 if path.exists() else 28)

winjob._k32.CreateProcessW = die_after_creation
with ExitStack() as stack:
    job = winjob.JobObject()
    stack.callback(job.close)
    job.start([sys.executable, '-c', {payload!r}], path.parent, os.environ, stack)
"""
    result = subprocess.run([sys.executable, "-c", host], capture_output=True, timeout=15)
    assert result.returncode == 27, result.stderr.decode(errors="replace")
    time.sleep(0.15)
    size = heartbeat.stat().st_size
    time.sleep(0.3)
    assert heartbeat.stat().st_size == size, "child survived abrupt host exit"
