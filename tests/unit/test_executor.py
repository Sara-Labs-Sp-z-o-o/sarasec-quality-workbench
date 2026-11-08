from __future__ import annotations

import socket
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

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

PY = Path(sys.executable).resolve()
POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="POSIX behavior")


@pytest.fixture
def policy() -> CommandPolicy:
    return CommandPolicy(
        allowed_binaries=frozenset({PY.name}), search_path=str(PY.parent), isolate_network=False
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


def test_missing_cwd_and_missing_binary(policy: CommandPolicy, tmp_path: Path) -> None:
    with pytest.raises(ExecError):
        run_command(CommandSpec((PY.name,), tmp_path / "nope"), policy)
    empty = CommandPolicy(frozenset({"definitely-not-installed"}), search_path=str(tmp_path))
    with pytest.raises(ExecError):
        run_command(CommandSpec(("definitely-not-installed",), tmp_path), empty)


@POSIX_ONLY
def test_exec_failure_is_failed_to_start(policy: CommandPolicy, target: Path) -> None:
    bad = target.parent / "bin"
    bad.mkdir()
    exe = bad / "tool"
    exe.write_text("not executable")
    exe.chmod(0o755)
    pol = CommandPolicy(frozenset({"tool"}), search_path=str(bad), isolate_network=False)
    r = run_command(CommandSpec(("tool",), target), pol)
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


def test_offline_execution_is_refused_when_no_boundary_exists(
    target: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(executor, "network_isolation_wrapper", lambda: None)
    pol = CommandPolicy(frozenset({PY.name}), search_path=str(PY.parent))
    with pytest.raises(ExecError, match="offline"):
        run_command(py(target, "print(1)"), pol)


def test_explicit_network_commands_do_not_need_the_boundary(
    target: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(executor, "network_isolation_wrapper", lambda: None)
    pol = CommandPolicy(frozenset({PY.name}), search_path=str(PY.parent))
    assert run_command(py(target, "print(1)", network=True), pol).ok


@pytest.mark.skipif(
    executor.network_isolation_wrapper() is None, reason="no network sandbox on this host"
)
def test_network_is_blocked_by_default_and_allowed_on_request(target: Path, listener: int) -> None:
    pol = CommandPolicy(frozenset({PY.name}), search_path=str(PY.parent))
    assert run_command(connect_spec(target, listener, network=True), pol).exit_code == 0
    blocked = run_command(connect_spec(target, listener), pol)
    assert blocked.status is ExecStatus.COMPLETED
    assert blocked.exit_code == 7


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
