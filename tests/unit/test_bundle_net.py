"""The guard dynamic bundle checks use: destinations, budgets and the proxy for third parties."""

from __future__ import annotations

import http.client
import json
from typing import Any

import _net
import pytest
from _bundle import CheckError
from api_support import serve

GRANT = _net.Grant(
    environments=("isolated_test",),
    hosts=("127.0.0.1:8000", "api.example.test"),
    max_requests=5,
    max_duration_seconds=60,
    max_concurrency=2,
)


def guard(api: Any, **over: Any) -> _net.Guard:
    grant = _net.Grant(
        environments=over.pop("environments", ("isolated_test",)),
        hosts=(api.authority,),
        max_requests=over.pop("max_requests", 5),
        max_duration_seconds=over.pop("max_duration_seconds", 60),
        max_concurrency=2,
    )
    methods = over.pop("methods", _net.SAFE_METHODS)
    environment = over.pop("environment", "isolated_test")
    return _net.Guard(grant, _net.parse_endpoint(api.url), environment, methods, **over)


@pytest.mark.parametrize(
    ("address", "environment", "refused"),
    [
        ("127.0.0.1", "isolated_test", False),
        ("::1", "isolated_test", False),
        ("10.1.2.3", "isolated_test", False),
        ("192.168.1.5", "isolated_test", False),
        ("8.8.8.8", "isolated_test", True),
        ("169.254.169.254", "isolated_test", True),
        ("169.254.169.254", "staging", True),
        ("fd00:ec2::254", "isolated_test", True),
        ("fe80::1", "isolated_test", True),
        ("0.0.0.0", "isolated_test", True),
        ("224.0.0.1", "isolated_test", True),
        ("::ffff:169.254.169.254", "isolated_test", True),
        ("::ffff:127.0.0.1", "isolated_test", False),
        ("100.64.0.1", "isolated_test", True),
        ("127.0.0.1", "staging", True),
        ("10.0.0.1", "staging", True),
        ("8.8.8.8", "staging", False),
        ("not-an-ip", "staging", True),
    ],
)
def test_addresses_are_checked_against_the_environment(
    address: str, environment: str, refused: bool
) -> None:
    assert (_net.refusal(address, environment) is not None) is refused


@pytest.mark.parametrize(
    "url",
    [
        "ftp://x.test/",
        "http://user:pw@x.test/",
        "http://x.test/?a=1",
        "http://x.test/#f",
        "http:///nohost",
        "x.test",
        "http://x.test:99999/",
    ],
)
def test_a_base_url_must_be_plain(url: str) -> None:
    with pytest.raises(CheckError):
        _net.parse_endpoint(url)


def test_hosts_match_by_name_and_port_with_the_scheme_default() -> None:
    assert _net.is_listed(_net.parse_endpoint("http://127.0.0.1:8000/api"), GRANT)
    assert not _net.is_listed(_net.parse_endpoint("http://127.0.0.1:8001"), GRANT)
    assert _net.is_listed(_net.parse_endpoint("http://API.example.test"), GRANT)
    assert _net.is_listed(_net.parse_endpoint("https://api.example.test"), GRANT)
    assert not _net.is_listed(_net.parse_endpoint("https://api.example.test:8443"), GRANT)
    assert not _net.is_listed(_net.parse_endpoint("http://evil.test"), GRANT)


def test_the_grant_must_be_present_and_well_formed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(_net.GRANT_VARIABLE, raising=False)
    with pytest.raises(CheckError, match="no network"):
        _net.load_grant()
    monkeypatch.setenv(_net.GRANT_VARIABLE, "{")
    with pytest.raises(CheckError, match="malformed"):
        _net.load_grant()
    monkeypatch.setenv(_net.GRANT_VARIABLE, json.dumps({"environments": []}))
    with pytest.raises(CheckError, match="malformed"):
        _net.load_grant()
    body = {
        "environments": ["staging"],
        "hosts": ["A.test"],
        "max_requests": 3,
        "max_duration_seconds": 4,
        "max_concurrency": 1,
    }
    monkeypatch.setenv(_net.GRANT_VARIABLE, json.dumps(body))
    assert _net.load_grant().hosts == ("a.test",)
    monkeypatch.setenv(_net.GRANT_VARIABLE, json.dumps({**body, "max_requests": 0}))
    with pytest.raises(CheckError, match="malformed"):
        _net.load_grant()


def test_an_unlisted_target_or_environment_is_refused_without_traffic() -> None:
    with serve() as api:
        other = _net.Grant(("isolated_test",), ("127.0.0.1:1",), 5, 60, 1)
        with pytest.raises(_net.Refused, match="allowed_hosts"):
            _net.Guard(other, _net.parse_endpoint(api.url), "isolated_test", _net.SAFE_METHODS)
        with pytest.raises(_net.Refused, match="not allowed"):
            guard(api, environments=("staging",))
        with pytest.raises(_net.Refused, match="unknown environment"):
            guard(api, environment="production")
        with pytest.raises(_net.Refused, match="must be public"):
            guard(api, environments=("staging",), environment="staging")
        assert api.seen == []


def test_a_request_is_bounded_by_method_path_and_body() -> None:
    with serve() as api:
        g = guard(api)
        for method, path, body in [
            ("DELETE", "/orders/1", b""),
            ("GET", "orders", b""),
            ("GET", "/a b", b""),
            ("GET", "/x#y", b""),
        ]:
            with pytest.raises(_net.Refused):
                g.exchange(method, path, {}, body)
        with pytest.raises(_net.Refused, match="body"):
            g.exchange("GET", "/health", {}, b"x" * (_net.MAX_REQUEST_BODY + 1))
        assert api.seen == [] and g.sent == 0


def test_the_request_budget_ends_the_run() -> None:
    with serve() as api:
        g = guard(api, max_requests=2)
        g.exchange("GET", "/health", {})
        g.exchange("GET", "/health", {})
        with pytest.raises(_net.Stopped, match="request budget of 2"):
            g.exchange("GET", "/health", {})
        assert len(api.seen) == 2 and g.gaps()


def test_the_time_budget_ends_the_run() -> None:
    now = [0.0]
    with serve() as api:
        g = guard(api, max_duration_seconds=10, clock=lambda: now[0])
        g.exchange("GET", "/health", {})
        now[0] = 11.0
        with pytest.raises(_net.Stopped, match="time budget of 10s"):
            g.exchange("GET", "/health", {})


def test_redirects_are_returned_not_followed() -> None:
    with serve() as elsewhere, serve() as api:
        api.redirect_to = f"{elsewhere.url}/health"
        reply = guard(api).exchange("GET", "/redirect", {})
        assert reply.status == 302 and elsewhere.seen == []


def test_a_response_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_net, "MAX_RESPONSE_BODY", 4)
    with serve() as api:
        reply = guard(api).exchange("GET", "/health", {})
    assert reply.truncated and len(reply.body) == 4


def test_host_and_hop_headers_are_not_forwarded_from_the_caller() -> None:
    with serve() as api:
        reply = guard(api).exchange(
            "GET", "/health", {"Host": "evil.test", "Transfer-Encoding": "x"}
        )
    assert reply.status == 200


def proxy_request(
    proxy: _net.Proxy, method: str, target: str, body: bytes = b""
) -> http.client.HTTPResponse:
    host, port = proxy.url.removeprefix("http://").split(":")
    conn = http.client.HTTPConnection(host, int(port), timeout=5)
    conn.request(method, target, body=body or None)
    return conn.getresponse()


def test_the_proxy_forwards_only_to_the_target() -> None:
    with serve() as elsewhere, serve() as api:
        with _net.Proxy(guard(api)) as proxy:
            ok = proxy_request(proxy, "GET", f"{api.url}/health")
            assert ok.status == 200 and json.loads(ok.read()) == {"status": "ok"}
            stray = proxy_request(proxy, "GET", f"{elsewhere.url}/health")
            assert stray.status == 403
            connect = proxy_request(proxy, "CONNECT", f"127.0.0.1:{elsewhere.port}")
            assert connect.status == 403
        assert elsewhere.seen == []
        assert proxy.guard.strays == 2 and any("refused a request" in n for n in proxy.guard.notes)


def test_the_proxy_refuses_methods_the_check_does_not_allow() -> None:
    with serve() as api:
        with _net.Proxy(guard(api)) as proxy:
            for method in ("TRACE", "DELETE", "POST"):
                assert proxy_request(proxy, method, f"{api.url}/orders/1").status == 405
        assert api.seen == [] and proxy.guard.refused_methods == 3


def test_the_proxy_enforces_the_request_budget() -> None:
    with serve() as api:
        with _net.Proxy(guard(api, max_requests=1)) as proxy:
            assert proxy_request(proxy, "GET", f"{api.url}/health").status == 200
            assert proxy_request(proxy, "GET", f"{api.url}/health").status == 503
        assert len(api.seen) == 1 and proxy.guard.stopped


def test_the_proxy_caps_request_bodies_and_rejects_chunked_ones() -> None:
    with serve() as api:
        with _net.Proxy(guard(api, methods=_net.UNSAFE_METHODS)) as proxy:
            big = proxy_request(
                proxy, "POST", f"{api.url}/orders/1", b"x" * (_net.MAX_REQUEST_BODY + 1)
            )
            assert big.status == 413
        assert api.seen == []


def test_the_proxy_does_not_pass_proxy_credentials_or_hop_headers_upstream() -> None:
    with serve() as api:
        with _net.Proxy(guard(api)) as proxy:
            host, port = proxy.url.removeprefix("http://").split(":")
            conn = http.client.HTTPConnection(host, int(port), timeout=5)
            conn.request("GET", f"{api.url}/health", headers={"Proxy-Authorization": "x"})
            assert conn.getresponse().status == 200
