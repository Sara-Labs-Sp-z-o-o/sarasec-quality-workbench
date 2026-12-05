"""The guard dynamic bundle checks use: destinations, budgets and the proxy for third parties."""

from __future__ import annotations

import http.client
import http.server
import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch

import _net
import pytest
from _bundle import CheckError
from api_support import Api, proxy_for, serve

from sarasec.core.egress import EgressBroker, resolve
from sarasec.core.egress_tls import EgressTLS
from sarasec.core.netgrant import NetworkGrant

GRANT = _net.Grant(
    environments=("isolated_test",),
    hosts=("127.0.0.1:8000", "api.example.test"),
    max_requests=5,
    max_duration_seconds=60,
    max_concurrency=2,
)


@contextmanager
def guarded(
    api: Api,
    *,
    resolver: Callable[[str, int], list[str]] | None = None,
    host_requests: int = 100,
    **over: Any,
) -> Iterator[_net.Guard]:
    """A guard whose requests go through a real host broker, as they do under the sandbox."""
    environments = over.pop("environments", ("isolated_test",))
    environment = over.pop("environment", "isolated_test")
    hosts = (api.authority,)
    grant = _net.Grant(
        environments=environments,
        hosts=hosts,
        max_requests=over.pop("max_requests", 5),
        max_duration_seconds=over.pop("max_duration_seconds", 60),
        max_concurrency=2,
    )
    methods = over.pop("methods", _net.SAFE_METHODS)
    broker = EgressBroker(
        NetworkGrant(environments, hosts, host_requests, 60, 2), resolver=resolver or resolve
    )
    with proxy_for(broker) as proxy:
        yield _net.Guard(
            grant, _net.parse_endpoint(api.url), environment, methods, proxy=proxy, **over
        )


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
        "http://x.test:0/",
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
            _net.Guard(
                other,
                _net.parse_endpoint(api.url),
                "isolated_test",
                _net.SAFE_METHODS,
                proxy="http://127.0.0.1:9",
            )
        with (
            pytest.raises(_net.Refused, match="not allowed"),
            guarded(api, environments=("staging",)),
        ):
            pass
        with (
            pytest.raises(_net.Refused, match="unknown environment"),
            guarded(api, environment="production"),
        ):
            pass
        assert api.seen == []


def test_the_host_refuses_a_target_that_does_not_fit_the_environment_before_any_traffic() -> None:
    with serve() as api:
        with guarded(api, environments=("staging",), environment="staging") as g:
            with pytest.raises(_net.Refused, match=r"\(address\).*must be public"):
                g.exchange("GET", "/health", {})
        assert api.seen == []


def test_a_guard_needs_the_hosts_egress_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(_net.PROXY_VARIABLE, raising=False)
    endpoint = _net.parse_endpoint("http://127.0.0.1:8000")
    with pytest.raises(_net.Refused, match="no egress proxy"):
        _net.Guard(GRANT, endpoint, "isolated_test", _net.SAFE_METHODS)
    for bad in ("ftp://127.0.0.1:9", "http://127.0.0.1", "nonsense", "http://:9"):
        monkeypatch.setenv(_net.PROXY_VARIABLE, bad)
        with pytest.raises(_net.Refused, match="malformed"):
            _net.Guard(GRANT, endpoint, "isolated_test", _net.SAFE_METHODS)


def test_a_request_is_bounded_by_method_path_and_body() -> None:
    with serve() as api, guarded(api) as g:
        for method, path, body in [
            ("DELETE", "/orders/1", b""),
            ("GET", "orders", b""),
            ("GET", "/a b", b""),
            ("GET", "/x#y", b""),
            ("GET", "/health\n", b""),
        ]:
            with pytest.raises(_net.Refused):
                g.exchange(method, path, {}, body)
        with pytest.raises(_net.Refused, match="body"):
            g.exchange("GET", "/health", {}, b"x" * (_net.MAX_REQUEST_BODY + 1))
        assert api.seen == [] and g.sent == 0


def test_the_request_budget_ends_the_run() -> None:
    with serve() as api, guarded(api, max_requests=2) as g:
        g.exchange("GET", "/health", {})
        g.exchange("GET", "/health", {})
        with pytest.raises(_net.Stopped, match="request budget of 2"):
            g.exchange("GET", "/health", {})
        assert len(api.seen) == 2 and g.gaps()


def test_the_time_budget_ends_the_run() -> None:
    now = [0.0]
    with serve() as api, guarded(api, max_duration_seconds=10, clock=lambda: now[0]) as g:
        g.exchange("GET", "/health", {})
        now[0] = 11.0
        with pytest.raises(_net.Stopped, match="time budget of 10s"):
            g.exchange("GET", "/health", {})


def test_a_budget_the_host_enforces_stops_the_run_and_keeps_what_ran() -> None:
    with serve() as api, guarded(api, host_requests=1) as g:
        assert g.exchange("GET", "/health", {}).status == 200
        with pytest.raises(_net.Stopped, match="request budget of 1"):
            g.exchange("GET", "/health", {})
        assert g.stopped is not None and len(api.seen) == 1


def test_redirects_are_returned_not_followed() -> None:
    with serve() as elsewhere, serve() as api, guarded(api) as g:
        api.redirect_to = f"{elsewhere.url}/health"
        reply = g.exchange("GET", "/redirect", {})
        assert reply.status == 302 and elsewhere.seen == []


def test_a_response_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_net, "MAX_RESPONSE_BODY", 4)
    with serve() as api, guarded(api) as g:
        reply = g.exchange("GET", "/health", {})
    assert reply.truncated and len(reply.body) == 4


def test_host_and_hop_headers_are_not_forwarded_from_the_caller() -> None:
    with serve() as api, guarded(api) as g:
        reply = g.exchange("GET", "/health", {"Host": "evil.test", "Transfer-Encoding": "x"})
    assert reply.status == 200


def test_headers_with_control_characters_are_dropped_not_sent() -> None:
    with serve() as api, guarded(api) as g:
        reply = g.exchange("GET", "/health", {"X-Probe-Null": "\x00", "X-Ok": "1"})
        assert reply.status == 200 and g.dropped_headers == 1
        assert "not sent" in g.altered() and g.gaps() == []


def proxy_request(
    proxy: _net.Proxy, method: str, target: str, body: bytes = b"", login: bool = True
) -> int | str:
    """The status the proxy answered with, or "dropped" when it closed the connection."""
    host, port, auth = _net._proxy_address(proxy.url)
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.request(method, target, body=body or None, headers=auth if login else {})
        return conn.getresponse().status
    except (http.client.HTTPException, OSError):
        return "dropped"
    finally:
        conn.close()


def test_the_proxy_forwards_only_to_the_target() -> None:
    with serve() as elsewhere, serve() as api, guarded(api) as g:
        with _net.Proxy(g) as proxy:
            assert proxy_request(proxy, "GET", f"{api.url}/health") == 200
            assert proxy_request(proxy, "GET", f"{elsewhere.url}/health") == "dropped"
            assert proxy_request(proxy, "CONNECT", f"127.0.0.1:{elsewhere.port}") == "dropped"
        assert elsewhere.seen == []
        assert proxy.guard.strays == 2 and any("refused a request" in n for n in proxy.guard.notes)


def test_the_proxy_drops_clients_without_its_secret() -> None:
    """On macOS the proxy listens on the host's loopback, where any local process can connect."""
    with serve() as api, guarded(api) as g, _net.Proxy(g) as proxy:
        assert proxy_request(proxy, "GET", f"{api.url}/health", login=False) == "dropped"
        assert api.seen == [] and g.sent == 0
        assert proxy_request(proxy, "GET", f"{api.url}/health") == 200


def test_the_proxy_refuses_methods_the_check_does_not_allow() -> None:
    with serve() as api, guarded(api) as g:
        with _net.Proxy(g) as proxy:
            for method in ("TRACE", "DELETE", "POST"):
                assert proxy_request(proxy, method, f"{api.url}/orders/1") == "dropped"
        assert api.seen == [] and proxy.guard.refused_methods == 3
        assert any("disallowed method" in gap for gap in proxy.guard.gaps())


def test_the_proxy_enforces_the_request_budget() -> None:
    with serve() as api, guarded(api, max_requests=1) as g:
        with _net.Proxy(g) as proxy:
            assert proxy_request(proxy, "GET", f"{api.url}/health") == 200
            assert proxy_request(proxy, "GET", f"{api.url}/health") == "dropped"
        assert len(api.seen) == 1 and proxy.guard.stopped


def test_the_proxy_caps_request_bodies() -> None:
    with serve() as api, guarded(api, methods=_net.UNSAFE_METHODS) as g:
        with _net.Proxy(g) as proxy:
            body = b"x" * (_net.MAX_REQUEST_BODY + 1)
            assert proxy_request(proxy, "POST", f"{api.url}/orders/1", body) == "dropped"
        assert api.seen == []


def test_the_proxy_never_invents_a_reply_when_the_target_is_down() -> None:
    with serve() as api:
        down = api
    with guarded(down) as g, _net.Proxy(g) as proxy:  # the API is gone; nothing answers
        assert proxy_request(proxy, "GET", f"{down.url}/health") == "dropped"


def test_the_local_proxy_uses_the_port_the_host_reserved(monkeypatch: pytest.MonkeyPatch) -> None:
    port = 31415
    monkeypatch.setenv(_net.LOCAL_PORT_VARIABLE, str(port))
    server = http.server.ThreadingHTTPServer
    with serve() as api, guarded(api) as g:
        # Capture the requested address without claiming a previously released socket.
        with patch.object(
            http.server,
            "ThreadingHTTPServer",
            side_effect=lambda address, handler: server((address[0], 0), handler),
        ) as bind:
            with _net.Proxy(g):
                assert bind.call_args.args[0] == ("127.0.0.1", port)
    monkeypatch.setenv(_net.LOCAL_PORT_VARIABLE, "not-a-port")
    with serve() as api, guarded(api) as g, pytest.raises(CheckError, match="local proxy"):
        _net.Proxy(g)


def test_a_target_that_is_down_is_unreachable_not_refused() -> None:
    with serve() as api:
        down = api
    with guarded(down) as g, pytest.raises(_net.Unreachable):
        g.exchange("GET", "/health", {})


def test_the_circuit_breaker_stops_the_run_after_repeated_failures() -> None:
    with serve() as api:
        down = api
    with guarded(down) as g:
        for _ in range(_net.BREAKER_THRESHOLD):
            with pytest.raises(_net.Unreachable):
                g.exchange("GET", "/health", {})
        with pytest.raises(_net.Stopped, match="consecutive connection failures"):
            g.exchange("GET", "/health", {})


def test_a_target_that_later_resolves_somewhere_forbidden_stops_the_run_and_keeps_findings() -> (
    None
):
    answers = iter([["127.0.0.1"], ["169.254.169.254"]])
    with serve() as api, guarded(api, resolver=lambda _h, _p: next(answers)) as g:
        assert g.exchange("GET", "/health", {}).status == 200
        with pytest.raises(_net.Stopped):
            g.exchange("GET", "/health", {})
        assert g.stopped is not None and "changed" in g.stopped
        assert len(api.seen) == 1


def test_a_target_that_is_never_acceptable_is_a_configuration_error() -> None:
    with serve() as api, guarded(api, resolver=lambda _h, _p: ["169.254.169.254"]) as g:
        with pytest.raises(_net.Refused, match="address"):
            g.exchange("GET", "/health", {})


def test_a_tls_target_is_reached_through_a_tunnel_the_host_can_refuse() -> None:
    with serve() as api:
        authority = api.authority
    endpoint = _net.parse_endpoint(f"https://{authority}")
    grant = _net.Grant(("staging",), (authority,), 5, 60, 2)
    broker = EgressBroker(
        NetworkGrant(("staging",), (authority,), 5, 60, 2), tls=EgressTLS(["127.0.0.1"])
    )
    with proxy_for(broker) as proxy:
        g = _net.Guard(grant, endpoint, "staging", _net.SAFE_METHODS, proxy=proxy)
        with pytest.raises(_net.Refused, match=r"\(address\)"):  # loopback is not public
            g.exchange("GET", "/health", {})


def test_a_tls_guard_trusts_the_run_ca_and_observes_the_host_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    upstream = EgressTLS(["127.0.0.1"])
    identity = EgressTLS(["127.0.0.1"])
    identity.upstream.load_verify_locations(cadata=upstream.ca_pem.decode())
    ca = tmp_path / "ca.pem"
    ca.write_bytes(identity.ca_pem)
    monkeypatch.setenv("SARASEC_EGRESS_CA", str(ca))
    with serve(tls=upstream.contexts["127.0.0.1"]) as api:
        network = NetworkGrant(("isolated_test",), (api.authority,), 1, 60, 2)
        broker = EgressBroker(network, tls=identity)
        endpoint = _net.parse_endpoint(f"https://{api.authority}")
        allowed = _net.Grant(("isolated_test",), (api.authority,), 5, 60, 2)
        with proxy_for(broker) as proxy:
            g = _net.Guard(allowed, endpoint, "isolated_test", _net.SAFE_METHODS, proxy=proxy)
            assert g.exchange("GET", "/health", {}).status == 200
            with pytest.raises(_net.Stopped, match="request budget of 1"):
                g.exchange("GET", "/health", {})
        assert len(api.seen) == 1 and broker.report().requests == 1
