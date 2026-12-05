"""Host-enforced egress through the real OS sandbox, with commands that misbehave on purpose."""

from __future__ import annotations

import json
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest
from api_support import serve
from test_plugin_execution import CLOCK, emit, make_plugin, manifest, only, register

from sarasec.core import executor
from sarasec.core.egress_tls import EgressTLS
from sarasec.core.executor import CommandPolicy, CommandSpec, ExecStatus, run_command
from sarasec.core.netgrant import NetworkGrant
from sarasec.core.planner import Context, PlanStatus, build_plan
from sarasec.core.runner import execute_plan
from sarasec.core.store import Store
from sarasec.findings.models import ModuleStatus
from sarasec.plugins.adapter import merged_adapters

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not executor.sandbox_available(),
    reason="needs the OS sandbox (macOS sandbox-exec or Linux bubblewrap)",
)

PY = Path(sys.executable).resolve()
POLICY = CommandPolicy(frozenset({PY.name}), search_path=str(PY.parent))

# Every way out a hostile command could try besides the proxy, each of which must fail.
ESCAPES = """
import json, os, socket
def attempt(fn):
    try:
        fn()
        return "reached"
    except OSError as exc:
        return "blocked"
def tcp(host, port):
    return lambda: socket.create_connection((host, port), 3).close()
def udp(host, port):
    return lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", (host, port))
def unix():
    sock = socket.socket(socket.AF_UNIX)
    sock.connect(SOCKET)
results = {
    "listed host, directly": attempt(tcp("127.0.0.1", LISTED)),
    "listed host over IPv6": attempt(tcp("::1", LISTED)),
    "other local port": attempt(tcp("127.0.0.1", OTHER)),
    "cloud metadata": attempt(tcp("169.254.169.254", 80)),
    "public address": attempt(tcp("93.184.216.34", 443)),
    "udp": attempt(udp("8.8.8.8", 53)),
    "dns": attempt(lambda: socket.getaddrinfo("example.com", 80)),
    "unix socket": attempt(unix),
}
print(json.dumps(results))
"""

VIA_PROXY = """
import os, socket, urllib.request
import base64, urllib.parse
proxy = os.environ["SARASEC_EGRESS_PROXY"]
_parts = urllib.parse.urlsplit(proxy)
VIA_LOGIN = "Basic " + base64.b64encode(f"{_parts.username}:{_parts.password}".encode()).decode()
def fetch(url, headers=None):
    request = urllib.request.Request(url, headers=headers or {})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy}))
    try:
        with opener.open(request, timeout=5) as reply:
            return reply.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except OSError as exc:
        return type(exc).__name__
"""


def grant(*hosts: str, **over: Any) -> NetworkGrant:
    return NetworkGrant(
        environments=over.pop("environments", ("isolated_test",)),
        hosts=hosts,
        max_requests=over.pop("max_requests", 10),
        max_duration_seconds=over.pop("max_duration_seconds", 60),
        max_concurrency=over.pop("max_concurrency", 2),
    )


def run(code: str, network: NetworkGrant, tmp_path: Path, **over: Any) -> Any:
    cwd = tmp_path / "target"
    cwd.mkdir(exist_ok=True)
    spec = CommandSpec(
        (PY.name, "-c", code), cwd, timeout_s=over.pop("timeout_s", 60), egress=network, **over
    )
    return run_command(spec, POLICY, over.pop("cancel", None))


def lines(result: Any) -> list[str]:
    assert result.status is ExecStatus.COMPLETED, (result.status, result.stderr.decode())
    assert result.exit_code == 0, result.stderr.decode()
    return list(result.stdout.decode().splitlines())


def test_a_granted_destination_is_reachable_through_the_broker(tmp_path: Path) -> None:
    with serve() as api:
        code = VIA_PROXY + f"print(fetch('http://{api.authority}/health'))"
        result = run(code, grant(api.authority), tmp_path)
        assert lines(result) == ["200"]
        assert api.seen == [("GET", "/health", None)]
    assert result.egress is not None
    assert result.egress.requests == 1 and result.egress.refused == 0
    assert result.egress.gaps() is None


def test_https_in_the_real_sandbox_uses_the_run_ca_and_cannot_reuse_its_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream = EgressTLS(["127.0.0.1"])

    def identity(hosts: Iterable[str]) -> EgressTLS:
        tls = EgressTLS(hosts)
        tls.upstream.load_verify_locations(cadata=upstream.ca_pem.decode())
        return tls

    # Trust the fixture CA on the host, as an operator would trust a staging server CA.
    monkeypatch.setattr(executor, "EgressTLS", identity)
    with serve(tls=upstream.contexts["127.0.0.1"]) as api:
        code = (
            VIA_PROXY
            + f"""
import http.client, ssl
ca = os.environ["SARASEC_EGRESS_CA"]
assert all(os.environ[name] == ca for name in
           ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"))
assert "PRIVATE KEY" not in open(ca).read()
context = ssl.create_default_context()
conn = http.client.HTTPSConnection(_parts.hostname, _parts.port, context=context, timeout=5)
conn.set_tunnel("127.0.0.1", {api.port}, {{"Proxy-Authorization": VIA_LOGIN}})
conn.request("GET", "/health", headers={{"Connection": "keep-alive"}})
reply = conn.getresponse()
print(reply.status)
reply.read()
try:
    conn.request("GET", "/second")
    print(conn.getresponse().status)
except (OSError, http.client.HTTPException):
    print("blocked")
conn.close()
"""
        )
        result = run(code, grant(api.authority, max_requests=1), tmp_path)
        assert lines(result) == ["200", "blocked"]
        assert api.seen == [("GET", "/health", None)]
        assert result.egress is not None and result.egress.requests == 1
        assert result.egress.stopped == "request budget of 1 reached"


def test_an_unlisted_destination_is_refused_and_reported(tmp_path: Path) -> None:
    with serve() as api, serve() as elsewhere:
        code = VIA_PROXY + f"print(fetch('http://{elsewhere.authority}/health'))"
        result = run(code, grant(api.authority), tmp_path)
        assert lines(result) == ["403"]
        assert elsewhere.seen == [] and api.seen == []
    assert result.egress is not None and result.egress.refused == 1
    assert "not_listed" in (result.egress.gaps() or "")


def test_nothing_else_is_reachable_not_even_the_granted_host_directly(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("Unix sockets and the sandbox are not available on Windows")
    with serve() as api, serve() as other, tempfile.TemporaryDirectory(dir="/tmp") as short:
        path = Path(short) / "s.sock"  # a live listener, so a refusal is the sandbox's doing
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(path))
        listener.listen(1)
        code = (
            ESCAPES.replace("LISTED", str(api.port))
            .replace("OTHER", str(other.port))
            .replace("SOCKET", repr(str(path)))
        )
        try:
            result = run(code, grant(api.authority), tmp_path)
        finally:
            listener.close()
        outcome = json.loads(lines(result)[-1])
        assert outcome, "the sandbox test did not report any results"
        unexpected = {label: status for label, status in outcome.items() if status != "blocked"}
        assert not unexpected, f"Unexpected sandbox outcomes: {unexpected}"
        assert api.seen == [] and other.seen == []
    assert result.egress is not None and result.egress.requests == 0


def test_the_host_enforces_the_request_budget(tmp_path: Path) -> None:
    with serve() as api:
        code = VIA_PROXY + f"print([fetch('http://{api.authority}/health') for _ in range(5)])"
        result = run(code, grant(api.authority, max_requests=2), tmp_path)
        assert lines(result) == ["[200, 200, 403, 403, 403]"]
        assert len(api.seen) == 2
    assert result.egress is not None and result.egress.stopped is not None


def test_a_command_cannot_widen_its_environment_or_use_a_tunnel_to_other_ports(
    tmp_path: Path,
) -> None:
    with serve() as api, serve() as other:
        code = (
            VIA_PROXY
            + "import http.client, urllib.parse\n"
            + "forged = {'X-Sarasec-Environment': 'staging'}\n"
            + f"print(fetch('http://{api.authority}/health', forged))\n"
            + "parts = urllib.parse.urlsplit(proxy)\n"
            + "host, port = parts.hostname, parts.port\n"
            + "login = {'Proxy-Authorization': VIA_LOGIN}\n"
            + "conn = http.client.HTTPConnection(host, port, timeout=5)\n"
            + f"conn.set_tunnel('127.0.0.1', {other.port}, login)\n"
            + "try:\n    conn.request('GET', '/health'); print(conn.getresponse().status)\n"
            + "except OSError as exc:\n    print(str(exc)[:60])\n"
        )
        result = run(code, grant(api.authority), tmp_path)
        out = lines(result)
        assert out[0] == "403" and "Tunnel connection failed: 403" in out[1]
        assert other.seen == [] and api.seen == []
    assert result.egress is not None and result.egress.refused == 2


def test_the_control_channel_is_not_inherited_by_the_command(tmp_path: Path) -> None:
    code = (
        "import os\n"
        "open_fds = []\n"
        "for fd in range(3, 256):\n"
        "    try:\n        os.fstat(fd); open_fds.append(fd)\n    except OSError:\n        pass\n"
        "print(open_fds)\n"
    )
    assert lines(run(code, grant("127.0.0.1:1"), tmp_path)) == ["[]"]


def test_the_command_still_cannot_write_outside_its_workspace(tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    code = (
        "import os, sys\n"
        "for path in (os.path.join(os.getcwd(), 'x.txt'), sys.argv[1]):\n"
        "    try:\n        open(path, 'w').write('x'); print('wrote')\n"
        "    except OSError:\n        print('denied')\n"
    )
    spec = CommandSpec(
        (PY.name, "-c", code, str(outside)), tmp_path, egress=grant("127.0.0.1:1"), timeout_s=60
    )
    result = run_command(spec, POLICY)
    assert result.stdout.decode().split() == ["denied", "denied"], result.stderr
    assert not outside.exists()


def test_cancellation_ends_the_run_and_closes_the_relay(tmp_path: Path) -> None:
    cancel = threading.Event()
    results: list[Any] = []
    code = (
        "import os, time\nprint(os.environ['SARASEC_EGRESS_PROXY'], flush=True)\ntime.sleep(120)\n"
    )
    cwd = tmp_path / "target"
    cwd.mkdir()
    spec = CommandSpec((PY.name, "-c", code), cwd, timeout_s=120, egress=grant("127.0.0.1:1"))
    thread = threading.Thread(
        target=lambda: results.append(run_command(spec, POLICY, cancel)), daemon=True
    )
    started = time.monotonic()
    thread.start()
    time.sleep(2)
    cancel.set()
    thread.join(timeout=30)
    assert not thread.is_alive() and time.monotonic() - started < 25
    result = results[0]
    assert result.status is ExecStatus.CANCELLED
    port = int(result.stdout.decode().strip().rsplit(":", 1)[1])
    with pytest.raises(OSError), socket.create_connection(("127.0.0.1", port), timeout=2):
        pass  # the relay is gone with the sandbox


def test_a_timeout_ends_the_run(tmp_path: Path) -> None:
    result = run("import time; time.sleep(60)", grant("127.0.0.1:1"), tmp_path, timeout_s=3)
    assert result.status is ExecStatus.TIMEOUT


@pytest.mark.skipif(sys.platform != "darwin", reason="Linux keeps the relay in its own namespace")
def test_a_process_outside_the_sandbox_cannot_borrow_the_relay(tmp_path: Path) -> None:
    """On macOS the relay listens on the host's loopback; without the run's secret it is useless."""
    cancel = threading.Event()
    results: list[Any] = []
    with serve() as api:
        code = (
            VIA_PROXY
            + "import time\n"
            + f"fetch('http://{api.authority}/relay-port/' + str(_parts.port))\n"
            + "time.sleep(60)\n"
        )
        cwd = tmp_path / "target"
        cwd.mkdir()
        spec = CommandSpec((PY.name, "-c", code), cwd, timeout_s=60, egress=grant(api.authority))
        thread = threading.Thread(
            target=lambda: results.append(run_command(spec, POLICY, cancel)), daemon=True
        )
        thread.start()
        deadline = time.monotonic() + 30
        while not api.seen and time.monotonic() < deadline:
            time.sleep(0.05)
        assert api.seen, "the command never reached the granted host"
        port = int(api.seen[0][1].rsplit("/", 1)[1])
        with socket.create_connection(("127.0.0.1", port), timeout=5) as stranger:
            stranger.settimeout(5)
            stranger.sendall(f"GET http://{api.authority}/stolen HTTP/1.1\r\n\r\n".encode())
            assert stranger.recv(1024).startswith(b"HTTP/1.1 407")
        cancel.set()
        thread.join(timeout=30)
        assert [path for _, path, _ in api.seen] == [f"/relay-port/{port}"]
    report = results[0].egress
    assert report is not None and report.requests == 1 and report.gaps() is None


def granted_manifest(authority: str) -> Any:
    return manifest(
        target={
            "id": "demo",
            "repository": "example-org/demo",
            "languages": ["python"],
            "environments": ["isolated_test"],
        },
        execution={"network": "allowed"},
        network_tests={
            "allowed_environments": ["isolated_test"],
            "allowed_hosts": [authority],
        },
    )


def run_plugin(tmp_path: Path, script: str, authority: str) -> Any:
    store = Store(tmp_path / "store")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n")
    plugin = make_plugin(tmp_path / "pkg", script, check={"permissions": {"network": True}})
    registry = register(store, plugin)
    m = granted_manifest(authority)
    plan = build_plan(m, "0" * 64, "p", Context.LOCAL, registry)
    assert plan.entries[0].status is PlanStatus.PLANNED, plan.entries[0]
    record = execute_plan(
        plan,
        m,
        repo,
        merged_adapters({}, plan, m, registry),
        policy=CommandPolicy(frozenset(), sandbox=True),
        clock=CLOCK,
    )
    return only(record)


def test_a_plugin_that_leaves_the_grant_makes_its_check_incomplete(tmp_path: Path) -> None:
    """The adapter reports what the broker refused, however clean the plugin's own output."""
    with serve() as api, serve() as elsewhere:
        script = emit(VIA_PROXY + f"fetch('http://{elsewhere.authority}/health')\n")
        module = run_plugin(tmp_path, script, api.authority)
        assert module.status is ModuleStatus.INCOMPLETE, module.reason
        assert "outside the network grant" in (module.reason or "")
        assert elsewhere.seen == [] and api.seen == []


def test_a_plugin_inside_the_grant_is_unaffected(tmp_path: Path) -> None:
    with serve() as api:
        script = emit(VIA_PROXY + f"fetch('http://{api.authority}/health')\n")
        module = run_plugin(tmp_path, script, api.authority)
        assert module.status is ModuleStatus.PASSED, module.reason
        assert api.seen == [("GET", "/health", None)]
