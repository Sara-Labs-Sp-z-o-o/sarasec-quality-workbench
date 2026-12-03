"""Native boundary smoke test. Only disposable files and loopback sockets are used."""

from __future__ import annotations

import importlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import IO

import pytest
from api_support import serve
from bundle_support import module_of, run_key
from test_egress import grant

from sarasec.bundle import BUNDLE_DIR
from sarasec.core import executor, winjob, winstage
from sarasec.core.egress import EgressBroker
from sarasec.core.egress_pipe import PipeEgressServer, relay_pipe_request
from sarasec.core.planner import Context
from sarasec.core.winappcontainer import AppContainer, _registry_read_capability, disposable_profile
from sarasec.core.winjob import BROKER_READ_HANDLE, BROKER_WRITE_HANDLE, JobObject, WindowsProcess
from sarasec.core.winstage import WindowsBundleCheck, seal_inputs
from sarasec.findings.models import ModuleStatus

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="native Windows AppContainer")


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
        assert child.broker is None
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
    ruff_source = shutil.which("ruff.exe")
    assert ruff_source, "Ruff must be available from the locked test environment"
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"host")

    with disposable_profile() as profile, _listener() as port:
        inputs = tmp_path / "inputs"
        inputs.mkdir()
        seal_inputs(inputs, profile)
        runtime = inputs / "runtime"
        runtime.mkdir()
        probe = runtime / "probe.exe"
        shutil.copy2(probe_source, probe)
        ruff = Path(shutil.copy2(ruff_source, runtime / "ruff.exe"))
        checkout = inputs / "checkout"
        checkout.mkdir()
        target = checkout / "app.py"
        target.write_bytes(b"import os\n")
        control = subprocess.run(
            [str(probe), str(port)], capture_output=True, text=True, timeout=10
        )
        assert control.returncode == 0, control.stdout + control.stderr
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
                str(checkout),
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


def _wait_for_broker_bytes(stream: IO[bytes], count: int) -> None:
    if sys.platform != "win32":
        raise OSError("requires Windows named pipe inspection")
    import ctypes
    import msvcrt
    from ctypes import wintypes

    peek = ctypes.WinDLL("kernel32", use_last_error=True).PeekNamedPipe
    peek.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
    ]
    peek.restype = wintypes.BOOL
    handle = msvcrt.get_osfhandle(stream.fileno())
    available = wintypes.DWORD()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if not peek(handle, None, 0, None, ctypes.byref(available), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if available.value >= count:
            return
        time.sleep(0.01)
    pytest.fail("timed out waiting for the broker pipe request")


def test_appcontainer_can_use_a_broker_pipe_with_no_direct_tcp(tmp_path: Path) -> None:
    probe_source = os.environ.get("SARASEC_WINDOWS_PROBE")
    if not probe_source:
        pytest.skip("compile the Win32 probe and set SARASEC_WINDOWS_PROBE")

    with (
        serve() as allowed,
        serve() as denied,
        disposable_profile() as profile,
        _registry_read_capability() as (_, capability),
        ExitStack() as stack,
    ):
        broker = EgressBroker(grant(allowed.authority))
        stack.callback(broker.close)
        staged = tmp_path / "inputs"
        staged.mkdir()
        seal_inputs(staged, profile)
        executable = Path(shutil.copy2(probe_source, staged / "probe.exe"))
        argv = [str(executable), "--broker", allowed.authority, denied.authority, capability]
        env = executor.build_env(
            executor.CommandSpec(tuple(argv), staged),
            executor.CommandPolicy(frozenset()),
            profile.workspace,
        )
        env.update(LOCALAPPDATA=os.environ["LOCALAPPDATA"], PATH=str(staged))
        env[BROKER_READ_HANDLE.lower()] = "invalid"
        env[BROKER_WRITE_HANDLE.lower()] = "invalid"
        job = JobObject()
        stack.callback(job.close)
        process = job.start(
            argv,
            staged,
            env,
            stack,
            appcontainer_sid=profile.sid,
            _registry_read=True,
            broker_pipes=True,
        )
        pipes = process.broker
        assert pipes is not None

        try:
            tls = ssl.create_default_context()
            for api in (allowed, denied):
                head = f"GET http://{api.authority}/health HTTP/1.1\r\n"
                host = f"Host: {api.authority}\r\n\r\n"
                _wait_for_broker_bytes(pipes.requests, 4 + len((head + host).encode()))
                assert relay_pipe_request(pipes, broker, tls)
            code = process.wait(timeout=15)
        finally:
            job.close()
        assert code == 0, process.stderr.read(8192)
        assert process.stdout.read(64).strip() == b"broker probe complete"
        assert allowed.seen == [("GET", "/health", None)]
        assert not denied.seen
        assert broker.report().requests == 1 and broker.report().outside == 1


def test_appcontainer_has_no_broker_handles_by_default(tmp_path: Path) -> None:
    probe_source = os.environ.get("SARASEC_WINDOWS_PROBE")
    if not probe_source:
        pytest.skip("compile the Win32 probe and set SARASEC_WINDOWS_PROBE")
    with disposable_profile() as profile:
        seal_inputs(tmp_path, profile)
        executable = Path(shutil.copy2(probe_source, tmp_path / "probe.exe"))
        status, _, stderr = _run(
            profile.sid,
            [str(executable), "--no-broker"],
            tmp_path,
            profile.workspace,
            {BROKER_READ_HANDLE.lower(): "invalid", BROKER_WRITE_HANDLE.lower(): "invalid"},
        )
        assert status == 0, stderr


def test_broker_pipes_require_an_appcontainer(tmp_path: Path) -> None:
    with ExitStack() as stack:
        job = JobObject()
        stack.callback(job.close)
        with pytest.raises(OSError, match="broker pipes require an AppContainer"):
            job.start([sys.executable], tmp_path, {}, stack, broker_pipes=True)


_BROKER_CLIENT = """\
import json
import os
from _broker_pipe import inherited_client

client = inherited_client()
assert client is not None and inherited_client() is client
statuses = []
for authority in os.environ["SARASEC_TEST_AUTHORITIES"].split(","):
    with client.exchange("GET", f"http://{authority}/health", {}) as reply:
        statuses.append(reply.status)
print(json.dumps(statuses))
"""

_BUNDLED_GUARD_CLIENT = """\
import json
import os
import _net

authority = os.environ["SARASEC_TEST_AUTHORITIES"]
guard = _net.Guard(_net.load_grant(), _net.parse_endpoint(f"http://{authority}"),
                   "isolated_test", ("GET",))
reply = guard.exchange("GET", "/health", {})
print(json.dumps([reply.status, json.loads(reply.body)]))
"""


def _broker_spec(
    root: Path, authority: str, *others: str, code: str = _BROKER_CLIENT
) -> executor.CommandSpec:
    package = root / "package"
    package.mkdir()
    script = package / "client.py"
    script.write_text(code, encoding="ascii")
    for helper in ("_broker_pipe.py", "_bundle.py", "_net.py"):
        shutil.copy2(BUNDLE_DIR / "security" / helper, package / helper)
    checkout = root / "checkout"
    checkout.mkdir()
    network_grant = grant(authority)
    return executor.CommandSpec(
        (sys.executable, str(script)),
        checkout,
        timeout_s=45,
        egress=network_grant,
        extra_env={
            "SARASEC_TEST_AUTHORITIES": ",".join((authority, *others)),
            "SARASEC_NETWORK_GRANT": network_grant.to_json(),
        },
        windows_bundle_check=WindowsBundleCheck(package, Path("client.py"), "broker_probe"),
    )


def test_windows_executor_relays_scoped_requests_and_reports_refusals(tmp_path: Path) -> None:
    with serve() as allowed, serve() as denied:
        result = executor.run_command(
            _broker_spec(tmp_path, allowed.authority, denied.authority),
            executor.CommandPolicy(frozenset()),
        )
        assert result.status is executor.ExecStatus.COMPLETED
        assert result.exit_code == 0, result.stderr
        assert json.loads(result.stdout) == [200, 403]
        assert result.egress is not None and result.egress.requests == 1
        assert result.egress.outside == 1 and result.egress.gaps()
        assert allowed.seen == [("GET", "/health", None)] and not denied.seen


def test_bundled_http_guard_uses_the_windows_broker(tmp_path: Path) -> None:
    with serve() as api:
        result = executor.run_command(
            _broker_spec(tmp_path, api.authority, code=_BUNDLED_GUARD_CLIENT),
            executor.CommandPolicy(frozenset()),
        )
        assert result.status is executor.ExecStatus.COMPLETED
        assert result.exit_code == 0, result.stderr
        assert json.loads(result.stdout) == [200, {"status": "ok"}]
        assert result.egress is not None and result.egress.requests == 1
        assert result.egress.gaps() is None
        assert api.seen == [("GET", "/health", None)]


def test_windows_executor_does_not_launch_after_broker_startup_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broker_failed(*_args: object) -> None:
        raise OSError("fixture could not start the broker")

    def must_not_launch(*_args: object) -> int:
        pytest.fail("the staged child reached CreateProcessW after broker startup failed")

    monkeypatch.setattr(PipeEgressServer, "start", broker_failed)
    monkeypatch.setattr(vars(winjob)["_k32"], "CreateProcessW", must_not_launch)
    result = executor.run_command(
        _broker_spec(tmp_path, "127.0.0.1:1"), executor.CommandPolicy(frozenset())
    )
    assert result.status is executor.ExecStatus.FAILED_TO_START
    assert result.detail == "fixture could not start the broker"


def test_cancelled_windows_executor_revokes_an_open_broker_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with socket.create_server(("127.0.0.1", 0)) as listener, ThreadPoolExecutor() as worker:
        listener.settimeout(35)
        authority = f"127.0.0.1:{listener.getsockname()[1]}"
        cancel = threading.Event()
        upstream_closed = threading.Event()
        closed_before_wait: list[bool] = []
        process_class = vars(winjob)["_Process"]
        wait = process_class.wait

        def observe_wait(process: WindowsProcess, timeout: float | None = None) -> int:
            if timeout and cancel.is_set():
                closed_before_wait.append(upstream_closed.wait(3))
            return int(wait(process, timeout))

        monkeypatch.setattr(process_class, "wait", observe_wait)

        def monitor() -> None:
            connection, _ = listener.accept()
            with connection, connection.makefile("rb") as stream:
                connection.settimeout(10)
                assert stream.readline(100) == b"GET /health HTTP/1.1\r\n"
                while (line := stream.readline(100)) not in (b"\r\n", b""):
                    assert line
                assert line == b"\r\n"
                cancel.set()
                assert stream.read(1) == b""
                upstream_closed.set()

        upstream = worker.submit(monitor)
        try:
            result = executor.run_command(
                _broker_spec(tmp_path, authority), executor.CommandPolicy(frozenset()), cancel
            )
        finally:
            cancel.set()
        upstream.result(timeout=12)
        assert closed_before_wait == [True]
        assert result.status is executor.ExecStatus.CANCELLED
        assert result.egress is not None and result.egress.requests == 1


def test_appcontainer_runs_the_ruff_plugin_and_its_scanner(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_bytes(b'[project]\nname = "unrelated"\n')
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    target = checkout / "app.py"
    target.write_bytes(b"import os\n")
    (checkout / "ruff.toml").write_text("fix = true\nfix-only = true\n")

    # A checkout-local executable with the same name must not replace the approved scanner.
    (checkout / "ruff.exe").write_bytes(b"not the installed Ruff executable")

    result = module_of(
        run_key(tmp_path, checkout, "quality.ruff", {"paths": ["app.py"]}, sandbox=True)
    )

    assert result.coverage is not None and result.coverage.analyzed == 1, result
    assert result.coverage.detail and "config ruff.toml sha256:" in result.coverage.detail
    assert [(finding.rule_id, finding.path) for finding in result.findings] == [
        ("F401", "app.py"),
    ]
    assert target.read_bytes() == b"import os\n"


def test_appcontainer_refuses_a_bundled_check_outside_the_windows_allowlist(tmp_path: Path) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "app.py").write_bytes(b"import os\n")

    result = module_of(
        run_key(
            tmp_path,
            checkout,
            "quality.mutation_smoke",
            sandbox=True,
            context=Context.MANUAL,
            search_path=str(tmp_path / "tools"),
        )
    )

    assert result.status is ModuleStatus.ERROR
    assert "cannot confine the command on native Windows" in (result.reason or "")


def test_staged_windows_coverage_keeps_original_absolute_paths_distinct(tmp_path: Path) -> None:
    checkout = tmp_path / "repo"
    missed = checkout / "src" / "payment.py"
    covered = checkout / "repo" / "src" / "payment.py"
    for path in (missed, covered):
        path.parent.mkdir(parents=True)
        path.write_text("pass\n")
    (checkout / "coverage.json").write_text(
        json.dumps(
            {
                "meta": {},
                "files": {
                    str(missed): {"executed_lines": [], "missing_lines": [1]},
                    str(covered): {"executed_lines": [1], "missing_lines": []},
                },
            }
        )
    )

    result = module_of(
        run_key(
            tmp_path,
            checkout,
            "quality.coverage",
            {
                "reports": ["coverage.json"],
                "min_line_percent": 75,
                "critical_paths": ["src/payment.py", "repo/src/payment.py"],
                "min_critical_percent": 75,
            },
            sandbox=True,
        )
    )

    assert result.coverage is not None and result.coverage.analyzed == 2, result
    assert "50.0% (1/2)" in (result.coverage.detail or "")
    findings = {finding.rule_id: finding.message for finding in result.findings}
    assert set(findings) == {"coverage.below-threshold", "coverage.critical-below-threshold"}
    assert (
        "critical path src/payment.py line coverage 0.0%"
        in (findings["coverage.critical-below-threshold"])
    )


@pytest.mark.parametrize(
    ("filename", "contents", "reason"),
    [
        (
            "ruff.toml",
            'line-length = 20\n[lint]\nselect = ["E501"]\n',
            "Ruff configuration outside the checkout may be inherited (ruff.toml)",
        ),
        (
            "pyproject.toml",
            "[tool.ruff]\nline-length = 20\n",
            "Ruff configuration outside the checkout may be inherited (pyproject.toml)",
        ),
        (
            "pyproject.toml",
            '[project]\nname = "parent"\nrequires-python = ">=3.14"\n',
            "Ruff configuration outside the checkout may be inherited (pyproject.toml)",
        ),
        (
            "pyproject.toml",
            '[project]\nname = "parent"\nrequires_python = ">=3.14"\n',
            "Ruff configuration outside the checkout may be inherited (pyproject.toml)",
        ),
        ("pyproject.toml", "[", "cannot verify Ruff configuration outside the checkout"),
    ],
)
def test_windows_ruff_is_incomplete_when_it_would_inherit_parent_config(
    tmp_path: Path, filename: str, contents: str, reason: str
) -> None:
    (tmp_path / filename).write_text(contents, encoding="utf-8")
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "app.py").write_text(
        'message = "this line is long enough to violate the parent rule"\n'
    )

    result = module_of(run_key(tmp_path, checkout, "quality.ruff", sandbox=True))

    assert result.status is ModuleStatus.INCOMPLETE
    assert result.reason == reason


def test_windows_staging_cancel_prevents_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "app.py").write_bytes(b"import os\n")
    cancel = threading.Event()

    def cancel_copy(source: Path, destination: Path, check: Callable[[], None]) -> None:
        cancel.set()
        check()
        pytest.fail("staging passed its cancellation check")

    def must_not_launch(*args: object, **kwargs: object) -> None:
        pytest.fail("the job started a child after staging was cancelled")

    monkeypatch.setattr(winstage, "copy_checkout", cancel_copy)
    monkeypatch.setattr(JobObject, "start", must_not_launch)
    result = module_of(run_key(tmp_path, checkout, "quality.ruff", sandbox=True, cancel=cancel))

    assert result.status is ModuleStatus.CANCELLED


@pytest.mark.parametrize(
    "status",
    [
        executor.ExecStatus.COMPLETED,
        executor.ExecStatus.TIMEOUT,
        executor.ExecStatus.CANCELLED,
        executor.ExecStatus.OUTPUT_LIMIT,
    ],
)
def test_appcontainer_reaps_detached_descendants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: executor.ExecStatus
) -> None:
    winapi = importlib.import_module("_winapi")
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    package = tmp_path / "package"
    package.mkdir()
    child_code = (
        "import os, time\n"
        "from pathlib import Path\n"
        "(Path(os.environ['TMPDIR']) / 'child-started').touch()\n"
        "time.sleep(90)\n"
    )
    (package / "probe.py").write_text(
        f"""
import os
import subprocess
import sys
import time
from pathlib import Path

# Windows may redirect TEMP. TMPDIR is the exact profile path given by the executor.
workspace = Path(os.environ["TMPDIR"])
child = subprocess.Popen(
    [sys.executable, "-I", "-B", "-c", {child_code!r}],
    creationflags=subprocess.DETACHED_PROCESS,
)
print("started detached probe", flush=True)
while not (workspace / "child-started").exists():
    if child.poll() is not None:
        raise RuntimeError(f"detached probe exited early: {{child.returncode}}")
    time.sleep(0.02)
(workspace / "ready").write_text(str(child.pid), encoding="ascii")
while not (workspace / "release").exists():
    time.sleep(0.02)
if {status.value!r} == "output_limit":
    while True:
        print("x" * 2048, flush=True)
""",
        encoding="utf-8",
    )

    cancel = threading.Event()
    expire = threading.Event()
    if status is executor.ExecStatus.TIMEOUT:
        clock = SimpleNamespace(
            monotonic=lambda: time.monotonic() + (120 if expire.is_set() else 0),
            sleep=time.sleep,
        )
        monkeypatch.setattr(executor, "time", clock)
    spec = executor.CommandSpec(
        (sys.executable, "probe.py"),
        checkout,
        timeout_s=60,
        max_output_bytes=4096,
        windows_bundle_check=WindowsBundleCheck(package, Path("probe.py"), "process_tree_probe"),
    )
    with (
        disposable_profile() as profile,
        ThreadPoolExecutor(max_workers=1) as worker,
        ExitStack() as cleanup,
    ):
        cleanup.callback(cancel.set)

        @contextmanager
        def keep_profile() -> Iterator[AppContainer]:
            # Retain the disposable workspace for the host handshake and process assertion.
            yield profile

        monkeypatch.setattr(executor, "disposable_profile", keep_profile)
        run = worker.submit(executor.run_command, spec, executor.CommandPolicy(frozenset()), cancel)
        ready = profile.workspace / "ready"
        # Staging and interpreter startup can be slow on Windows CI. Trigger each outcome
        # only after the detached probe is ready, while keeping setup bounded.
        deadline = time.monotonic() + 50
        while True:
            try:
                pid = ready.read_text(encoding="ascii")
            except (FileNotFoundError, PermissionError):
                pid = ""
            if pid.isdecimal():
                break
            assert not run.done(), run.result()
            if time.monotonic() >= deadline:
                cancel.set()
                pytest.fail(f"detached child did not signal readiness: {run.result(timeout=15)}")
            time.sleep(0.02)

        handle = winapi.OpenProcess(winapi.SYNCHRONIZE, False, int(pid))
        cleanup.callback(winapi.CloseHandle, handle)
        assert winapi.WaitForSingleObject(handle, 0) == winapi.WAIT_TIMEOUT
        if status is executor.ExecStatus.CANCELLED:
            cancel.set()
        elif status is executor.ExecStatus.TIMEOUT:
            expire.set()
        else:
            (profile.workspace / "release").touch()
        result = run.result(timeout=15)
        assert result.status is status, result
        if status is executor.ExecStatus.COMPLETED:
            assert result.ok, result
        assert winapi.WaitForSingleObject(handle, 3000) == winapi.WAIT_OBJECT_0


def test_appcontainer_runs_mypy_with_checkout_config_and_private_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    sources = {
        "app.py": "def load(value):\n    return value\n",
        "mypy.ini": "[mypy]\nfiles = app.py\ndisallow_untyped_defs = True\n",
        "mypy.py": 'raise AssertionError("the checkout must not supply mypy")\n',
    }
    for path, text in sources.items():
        (checkout / path).write_bytes(text.encode())

    cache_paths: list[Path] = []

    @contextmanager
    def tracked_profile() -> Iterator[AppContainer]:
        with disposable_profile() as profile:
            cache_paths.append(profile.workspace / "mypy-cache")
            yield profile

    monkeypatch.setattr(executor, "disposable_profile", tracked_profile)
    result = module_of(
        run_key(
            tmp_path,
            checkout,
            "quality.mypy",
            sandbox=True,
            search_path=str(tmp_path / "empty-path"),
        )
    )

    assert result.status is ModuleStatus.FINDINGS, result.reason
    assert len(cache_paths) == 1 and not cache_paths[0].exists()
    assert result.coverage is not None and result.coverage.analyzed == 1, result
    assert [(finding.rule_id, finding.path) for finding in result.findings] == [
        ("no-untyped-def", "app.py"),
    ]
    assert {path.name: path.read_bytes() for path in checkout.iterdir()} == {
        name: text.encode() for name, text in sources.items()
    }


def test_windows_mypy_refuses_checkout_configured_plugins(tmp_path: Path) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "app.py").write_text("value: int = 1\n")
    (checkout / "mypy.ini").write_text("[mypy]\nfiles = app.py\nplugins = plugin.py\n")
    (checkout / "plugin.py").write_text('raise AssertionError("unexpected plugin load")\n')

    result = module_of(run_key(tmp_path, checkout, "quality.mypy", sandbox=True))

    assert result.status is ModuleStatus.INCOMPLETE
    assert "Windows mypy cannot use checkout-configured plugins" in (result.reason or "")


@pytest.mark.parametrize("follow_fixture", [False, True], ids=["excluded", "followed"])
def test_windows_mypy_checks_suppressions_only_in_analyzed_sources(
    tmp_path: Path, follow_fixture: bool
) -> None:
    checkout = tmp_path / "checkout"
    sources = checkout / "Missing target module, package, files, or command\u2028"
    sources.mkdir(parents=True)
    (sources / "app.py").write_bytes(b"import fixture\n" if follow_fixture else b"x: int = 1\n")
    (checkout / "fixture.py").write_bytes(b"import missing_dep  # type: ignore[import-not-found]\n")
    (checkout / "mypy.ini").write_bytes(b"[mypy]\nfiles = .\nexclude = fixture[.]py$\n")

    result = module_of(run_key(tmp_path, checkout, "quality.mypy", sandbox=True))

    if follow_fixture:
        assert result.status is ModuleStatus.INCOMPLETE, result.reason
        assert "source comments can suppress import errors" in (result.reason or "")
    else:
        assert result.status is ModuleStatus.PASSED, result
        assert result.coverage is not None and result.coverage.analyzed == 1, result


@pytest.mark.parametrize("suppression", ["config", "inline"])
def test_windows_mypy_does_not_pass_when_dependency_types_are_hidden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suppression: str
) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    import_line = "from typed_dep import f"
    config = "[mypy]\nfiles = app.py\n"
    if suppression == "config":
        config += "[mypy-typed_dep]\nignore_missing_imports = True\n"
    else:
        import_line += "  # type: ignore[import-not-found]"
    (checkout / "app.py").write_text(import_line + '\nf("text")\n')
    (checkout / "mypy.ini").write_text(config)
    host_types = tmp_path / "host-types"
    host_types.mkdir()
    (host_types / "typed_dep.pyi").write_text("def f(value: int) -> None: ...\n")
    monkeypatch.setenv("MYPYPATH", str(host_types))
    reference = subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "mypy",
            "--no-incremental",
            "--cache-dir",
            str(tmp_path / "host-cache"),
        ],
        cwd=checkout,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert reference.returncode == 1, reference.stdout + reference.stderr
    assert "[arg-type]" in reference.stdout

    result = module_of(run_key(tmp_path, checkout, "quality.mypy", sandbox=True))

    assert result.status is ModuleStatus.INCOMPLETE, result.reason
    assert "cannot verify dependency type coverage" in (result.reason or "")
