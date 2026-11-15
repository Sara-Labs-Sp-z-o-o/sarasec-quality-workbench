"""The host's egress broker: destinations, addresses, budgets and bounds, without a sandbox."""

from __future__ import annotations

import contextlib
import os
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from api_support import Api, serve

from sarasec.core import egress
from sarasec.core.egress import EgressBroker, EgressReport
from sarasec.core.netgrant import NetworkGrant

posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="the sandbox's relay passes descriptors, which needs POSIX"
)


def pass_fd(control: socket.socket, fd: int) -> None:
    """Send a descriptor to the server the way the sandbox's relay does."""
    if sys.platform == "win32":
        pytest.skip("descriptor passing needs POSIX")
    socket.send_fds(control, [b"c"], [fd])


def grant(
    *hosts: str, environments: tuple[str, ...] = ("isolated_test",), **over: Any
) -> NetworkGrant:
    return NetworkGrant(
        environments=environments,
        hosts=hosts,
        max_requests=over.pop("max_requests", 5),
        max_duration_seconds=over.pop("max_duration_seconds", 60),
        max_concurrency=over.pop("max_concurrency", 2),
        unreachable_hosts=over.pop("unreachable_hosts", ()),
    )


def talk(broker: EgressBroker, raw: bytes, *, half_close: bool = True) -> bytes:
    """Send raw bytes to the broker over a socket pair; return everything it answered."""
    client, server = socket.socketpair()
    thread = threading.Thread(target=broker.serve, args=(server,), daemon=True)
    thread.start()
    client.settimeout(10)
    with contextlib.suppress(OSError):  # the broker may answer and hang up before we finish
        client.sendall(raw)
        if half_close:
            client.shutdown(socket.SHUT_WR)
    chunks = []
    try:
        while data := client.recv(65536):
            chunks.append(data)
    except OSError:
        pass
    client.close()
    thread.join(timeout=10)
    return b"".join(chunks)


def get(path: str, authority: str, *extra: str) -> bytes:
    lines = [f"GET http://{authority}{path} HTTP/1.1", f"Host: {authority}", *extra]
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def status(reply: bytes) -> int:
    return int(reply.split(b" ", 2)[1])


def phrase(reply: bytes) -> str:
    return reply.split(b"\r\n", 1)[0].decode().split(" ", 2)[2]


@contextmanager
def broker_for(api: Api, **over: Any) -> Iterator[EgressBroker]:
    broker = EgressBroker(
        grant(api.authority, environments=over.pop("environments", ("isolated_test",))),
        **over,
    )
    try:
        yield broker
    finally:
        broker.close()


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
        ("0.1.2.3", "isolated_test", True),
        ("fec0::1", "staging", True),
        ("224.0.0.1", "isolated_test", True),
        ("::ffff:169.254.169.254", "isolated_test", True),
        ("::ffff:127.0.0.1", "isolated_test", False),
        ("100.64.0.1", "isolated_test", True),
        ("127.0.0.1", "staging", True),
        ("10.0.0.1", "staging", True),
        ("8.8.8.8", "staging", False),
        ("not-an-ip", "staging", True),
        ("2002:a9fe:a9fe::", "isolated_test", True),
        ("2002:7f00:1::", "isolated_test", False),
        ("2001:0:4136:e378:8000:63bf:3fff:fdd2", "isolated_test", True),
        ("168.63.129.16", "staging", True),
        ("100.100.100.200", "staging", True),
    ],
)
def test_addresses_are_checked_against_the_environment(
    address: str, environment: str, refused: bool
) -> None:
    assert (egress.address_refusal(address, environment) is not None) is refused


def test_an_address_may_fit_any_one_of_several_environments() -> None:
    both = ("isolated_test", "staging")
    assert egress.refusal_in("8.8.8.8", both) is None
    assert egress.refusal_in("10.0.0.1", both) is None
    assert egress.refusal_in("169.254.169.254", both) is not None


def test_hosts_match_by_name_and_port_and_a_bare_name_means_the_default_ports() -> None:
    hosts = ("127.0.0.1:8000", "API.example.test")
    assert egress.is_listed("127.0.0.1", 8000, hosts)
    assert not egress.is_listed("127.0.0.1", 8001, hosts)
    assert not egress.is_listed("127.0.0.1", 80, hosts)
    assert egress.is_listed("api.example.test", 80, hosts)
    assert egress.is_listed("api.example.test", 443, hosts)
    assert not egress.is_listed("api.example.test", 8443, hosts)
    assert not egress.is_listed("api.example.test.", 443, hosts)
    assert not egress.is_listed("evil.test", 443, hosts)


def test_a_listed_destination_is_forwarded_and_the_reply_comes_back_whole() -> None:
    with serve() as api, broker_for(api) as broker:
        reply = talk(broker, get("/health", api.authority, "Proxy-Authorization: Basic eA=="))
        assert status(reply) == 200 and b'"status": "ok"' in reply
        talk(broker, get("/missing?x=1", api.authority))  # the query string travels along
        assert api.seen == [("GET", "/health", None), ("GET", "/missing?x=1", None)]
        report = broker.report()
        assert report.requests == 2 and report.refused == 0 and report.bytes_down > 0


def test_headers_are_forwarded_without_the_proxy_and_hop_by_hop_ones() -> None:
    received: dict[str, str] = {}

    def echo(_conn: socket.socket, head: bytes) -> bytes:
        for line in head.decode().split("\r\n")[1:]:
            name, _, value = line.partition(":")
            received[name.lower()] = value.strip()
        return b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"

    with raw_server(echo) as (port, _):
        broker = EgressBroker(grant(f"127.0.0.1:{port}"))
        authority = f"127.0.0.1:{port}"
        raw = get(
            "/a",
            authority,
            "Authorization: Bearer t",
            "Proxy-Authorization: secret",
            "Connection: keep-alive",
            "Keep-Alive: 5",
            "Expect: 100-continue",
            f"{egress.ENVIRONMENT_HEADER}: isolated_test",
        )
        assert status(talk(broker, raw)) == 200
    assert received["authorization"] == "Bearer t"
    assert received["host"] == authority
    assert received["connection"] == "close"
    for name in ("proxy-authorization", "keep-alive", "expect", egress.ENVIRONMENT_HEADER):
        assert name not in received


@contextmanager
def raw_server(
    answer: Callable[[socket.socket, bytes], bytes],
) -> Iterator[tuple[int, list[bytes]]]:
    """A server that reads one request head, records it and writes whatever ``answer`` returns."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    heads: list[bytes] = []

    def loop() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                buffer = b""
                while b"\r\n\r\n" not in buffer:
                    data = conn.recv(65536)
                    if not data:
                        break
                    buffer += data
                heads.append(buffer)
                try:
                    conn.sendall(answer(conn, buffer.partition(b"\r\n\r\n")[0]))
                except OSError:
                    pass

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        yield int(srv.getsockname()[1]), heads
    finally:
        srv.close()


def test_an_unlisted_host_or_port_is_refused_without_any_traffic() -> None:
    with serve() as api, serve() as elsewhere, broker_for(api) as broker:
        reply = talk(broker, get("/health", elsewhere.authority))
        assert status(reply) == 403 and phrase(reply).startswith("not_listed:")
        assert b"X-Sarasec-Egress: refused" in reply
        reply = talk(broker, get("/health", f"127.0.0.1:{api.port + 1}"))
        assert status(reply) == 403
        reply = talk(broker, f"CONNECT 127.0.0.1:{elsewhere.port} HTTP/1.1\r\n\r\n".encode())
        assert status(reply) == 403
        assert elsewhere.seen == [] and api.seen == []
        report = broker.report()
        assert report.refused == 3 and report.requests == 0
        assert report.gaps() is not None and "not_listed" in report.gaps()  # type: ignore[operator]


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"garbage\r\n\r\n",
        b"GET / HTTP/1.1\r\n\r\n",  # origin-form: not a proxy request
        b"GET https://x.test/ HTTP/1.1\r\n\r\n",  # TLS goes through CONNECT
        b"GET http://user:pw@x.test/ HTTP/1.1\r\n\r\n",
        b"GET http://x.test/#f HTTP/1.1\r\n\r\n",
        b"GET http://x.test:0/ HTTP/1.1\r\n\r\n",
        b"GET http://x.test/ HTTP/2.0\r\n\r\n",
        b"GET http://x.test/a b HTTP/1.1\r\n\r\n",
        b"CONNECT x.test HTTP/1.1\r\n\r\n",
        b"CONNECT x.test:99999 HTTP/1.1\r\n\r\n",
        b"GET http://x.test/ HTTP/1.1\r\n folded: header\r\n\r\n",
        b"GET http://x.test/ HTTP/1.1\r\nBad Header: x\r\n\r\n",
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"\x00" * 40 + b"\r\n\r\n",  # a TLS hello
    ],
)
def test_malformed_requests_are_refused(raw: bytes) -> None:
    broker = EgressBroker(grant("x.test"))
    reply = talk(broker, raw)
    assert reply == b"" or status(reply) in (400, 403)
    assert broker.report().requests == 0


def test_the_request_head_is_bounded() -> None:
    broker = EgressBroker(grant("x.test"))
    reply = talk(
        broker, b"GET http://x.test/ HTTP/1.1\r\nX: " + b"a" * (egress.MAX_HEAD_BYTES + 10)
    )
    assert status(reply) == 400 and "exceeds" in phrase(reply)


def test_request_bodies_are_bounded_and_chunking_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(egress, "MAX_UPLOAD_BYTES", 8)
    with serve() as api, broker_for(api) as broker:
        big = f"POST http://{api.authority}/orders/1 HTTP/1.1\r\nContent-Length: 9\r\n\r\n123456789"
        reply = talk(broker, big.encode())
        assert status(reply) == 403 and phrase(reply).startswith("limit:")
        line = f"POST http://{api.authority}/o HTTP/1.1\r\n"
        for headers, body in (
            ("Transfer-Encoding: chunked", "0\r\n\r\n"),
            ("Content-Length: 1\r\nContent-Length: 2", "ab"),
            ("Content-Length: 5", "ab"),  # the body ends early
        ):
            assert status(talk(broker, f"{line}{headers}\r\n\r\n{body}".encode())) == 400
        assert api.seen == []


def test_a_request_smuggled_behind_the_first_is_never_sent() -> None:
    with serve() as api, broker_for(api) as broker:
        two = get("/health", api.authority) + get("/orders/1", api.authority)
        assert status(talk(broker, two)) == 200
        assert [path for _, path, _ in api.seen] == ["/health"]


def test_a_redirect_is_returned_and_not_followed() -> None:
    with serve() as elsewhere, serve() as api, broker_for(api) as broker:
        api.redirect_to = f"{elsewhere.url}/health"
        reply = talk(broker, get("/redirect", api.authority))
        assert status(reply) == 302 and elsewhere.seen == []


def test_a_response_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "MAX_DOWNLOAD_BYTES", 10)
    with serve() as api, broker_for(api) as broker:
        reply = talk(broker, get("/health", api.authority))
        assert len(reply) < 200 and any("over 10 bytes" in n for n in broker.report().notes)
        assert broker.report().truncated == 1 and "cut short" in (broker.report().gaps() or "")


def test_the_request_budget_ends_the_run() -> None:
    with serve() as api:
        broker = EgressBroker(grant(api.authority, max_requests=2))
        for _ in range(2):
            assert status(talk(broker, get("/health", api.authority))) == 200
        reply = talk(broker, get("/health", api.authority))
        assert status(reply) == 403 and "request budget of 2" in phrase(reply)
        assert len(api.seen) == 2 and broker.report().stopped is not None


def test_the_time_budget_ends_the_run() -> None:
    now = [0.0]
    with serve() as api:
        broker = EgressBroker(grant(api.authority, max_duration_seconds=10), clock=lambda: now[0])
        assert status(talk(broker, get("/health", api.authority))) == 200
        now[0] = 11.0
        reply = talk(broker, get("/health", api.authority))
        assert status(reply) == 403 and "time budget of 10s" in phrase(reply)


def test_concurrency_is_limited(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "HEAD_TIMEOUT_S", 0.3)
    release = threading.Event()

    def slow(_conn: socket.socket, _head: bytes) -> bytes:
        release.wait(5)
        return b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

    with raw_server(slow) as (port, _):
        broker = EgressBroker(grant(f"127.0.0.1:{port}", max_concurrency=1))
        first = threading.Thread(
            target=lambda: talk(broker, get("/", f"127.0.0.1:{port}")), daemon=True
        )
        first.start()
        deadline = threading.Event()
        while broker.report().requests < 1 and not deadline.wait(0.01):
            pass
        reply = talk(broker, get("/", f"127.0.0.1:{port}"))
        assert status(reply) == 503 and phrase(reply).startswith("busy:")
        release.set()
        first.join(timeout=5)


@pytest.mark.parametrize(
    ("addresses", "environments", "code"),
    [
        (["8.8.8.8"], ("isolated_test",), "address"),
        (["169.254.169.254"], ("isolated_test", "staging"), "address"),
        (["127.0.0.1"], ("staging",), "address"),
        (
            ["127.0.0.1", "169.254.169.254"],
            ("isolated_test",),
            "address",
        ),  # one bad answer is enough
    ],
)
def test_every_address_of_a_name_must_fit_the_environment(
    addresses: list[str], environments: tuple[str, ...], code: str
) -> None:
    broker = EgressBroker(
        grant("api.example.test", environments=environments),
        resolver=lambda _host, _port: addresses,
    )
    reply = talk(broker, get("/", "api.example.test"))
    assert status(reply) == 403 and phrase(reply).startswith(f"{code}:")
    assert broker.report().refused == 1


def test_the_connection_goes_to_the_checked_address_not_to_the_name() -> None:
    with serve() as api:
        asked: list[tuple[str, int]] = []

        def resolver(host: str, port: int) -> list[str]:
            asked.append((host, port))
            return ["127.0.0.1"]

        broker = EgressBroker(grant(f"api.example.test:{api.port}"), resolver=resolver)
        assert status(talk(broker, get("/health", f"api.example.test:{api.port}"))) == 200
        assert asked == [("api.example.test", api.port)]


def test_a_name_that_changes_its_answer_cannot_move_a_later_request() -> None:
    with serve() as api:
        answers = iter([["127.0.0.1"], ["169.254.169.254"]])
        broker = EgressBroker(
            grant(f"api.example.test:{api.port}"), resolver=lambda _h, _p: next(answers)
        )
        authority = f"api.example.test:{api.port}"
        assert status(talk(broker, get("/health", authority))) == 200
        reply = talk(broker, get("/health", authority))
        assert status(reply) == 403 and "169.254.169.254" in phrase(reply)
        assert len(api.seen) == 1


def test_a_plugin_may_narrow_its_environment_but_never_widen_it() -> None:
    with serve() as api:
        both = EgressBroker(grant(api.authority, environments=("isolated_test", "staging")))
        assert status(talk(both, get("/health", api.authority))) == 200
        narrowed = get("/health", api.authority, f"{egress.ENVIRONMENT_HEADER}: staging")
        reply = talk(both, narrowed)
        assert status(reply) == 403 and phrase(reply).startswith("address:")
        only = EgressBroker(grant(api.authority, environments=("isolated_test",)))
        widened = get("/health", api.authority, f"{egress.ENVIRONMENT_HEADER}: staging")
        reply = talk(only, widened)
        assert status(reply) == 403 and phrase(reply).startswith("environment:")
        assert len(api.seen) == 1


def test_an_unreachable_destination_is_a_gateway_error_not_a_refusal() -> None:
    with serve() as api:
        authority = api.authority
    broker = EgressBroker(grant(authority))  # the API is gone
    reply = talk(broker, get("/health", authority))
    assert status(reply) == 502 and b"X-Sarasec-Egress: unreachable" in reply
    report = broker.report()
    assert report.refused == 0 and report.unreachable == 1
    assert "could not reach their target" in (report.gaps() or "")


def test_a_target_the_manifest_expects_to_be_unreachable_is_not_a_gap() -> None:
    with serve() as api:
        authority = api.authority
    broker = EgressBroker(grant(authority, unreachable_hosts=(authority,)))
    reply = talk(broker, get("/health", authority))
    assert status(reply) == 502
    assert broker.report().unreachable == 0 and broker.report().gaps() is None


def test_a_tunnel_that_does_not_carry_tls_is_refused() -> None:
    srv, port = _echo_upstream()
    broker = EgressBroker(grant(f"127.0.0.1:{port}"))
    plain = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n" * 2  # two requests the host could not count
    reply = talk(broker, f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode() + plain)
    srv.close()
    assert reply.startswith(b"HTTP/1.1 200") and b"GET /" not in reply.upper()
    report = broker.report()
    assert report.refused == 1 and report.outside == 1
    assert "tunnel must carry TLS" in (report.gaps() or "")


def test_the_tls_prefix_alone_does_not_make_a_tunnel() -> None:
    srv, port = _echo_upstream()
    broker = EgressBroker(grant(f"127.0.0.1:{port}"))
    opening = f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode()
    talk(broker, opening + b"\x16\x03" + b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    srv.close()
    assert broker.report().outside == 1


def test_a_tunnel_is_cut_when_it_stops_being_tls_records() -> None:
    srv, port = _echo_upstream()
    broker = EgressBroker(grant(f"127.0.0.1:{port}"))
    client, server = socket.socketpair()
    thread = threading.Thread(target=broker.serve, args=(server,), daemon=True)
    thread.start()
    client.settimeout(10)
    client.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode())
    client.recv(1024)
    client.sendall(hello(b"hi"))
    assert client.recv(1024) == hello(b"hi").upper()
    client.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")  # a second message that is not TLS
    assert client.recv(1024) == b""  # the broker cut the tunnel
    thread.join(timeout=10)
    client.close()
    srv.close()
    report = broker.report()
    assert report.outside == 1 and "stopped being valid TLS" in " ".join(report.notes)


def test_a_tunnel_may_carry_later_records_split_anywhere() -> None:
    srv, port = _echo_upstream()
    broker = EgressBroker(grant(f"127.0.0.1:{port}"))
    stream = hello(b"hi") + b"\x17\x03\x03\x00\x05hello"
    opening = f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode()
    client, server = socket.socketpair()
    thread = threading.Thread(target=broker.serve, args=(server,), daemon=True)
    thread.start()
    client.settimeout(10)
    client.sendall(opening)
    client.recv(1024)
    for index in range(len(stream)):  # one byte at a time
        client.sendall(stream[index : index + 1])
    client.shutdown(socket.SHUT_WR)
    echoed = b""
    while data := client.recv(1024):
        echoed += data
    client.close()
    thread.join(timeout=10)
    srv.close()
    assert echoed == stream.upper() and broker.report().outside == 0


def test_the_next_checked_address_is_tried_when_the_first_does_not_accept() -> None:
    with serve() as api:
        broker = EgressBroker(
            grant(f"api.example.test:{api.port}"),
            resolver=lambda _h, _p: ["::1", "127.0.0.1"],
        )
        assert status(talk(broker, get("/health", f"api.example.test:{api.port}"))) == 200


def hello(extra: bytes = b"") -> bytes:
    """A record that starts like a TLS ClientHello: tunnels carry nothing but TLS records."""
    body = b"\x01" + extra
    return b"\x16\x03\x01" + len(body).to_bytes(2, "big") + body


def test_a_tunnel_carries_bytes_to_a_listed_destination() -> None:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def serve_echo() -> None:
        conn, _ = srv.accept()
        with conn:
            while data := conn.recv(1024):
                conn.sendall(data.upper())

    threading.Thread(target=serve_echo, daemon=True).start()
    broker = EgressBroker(grant(f"127.0.0.1:{port}"))
    client, server = socket.socketpair()
    thread = threading.Thread(target=broker.serve, args=(server,), daemon=True)
    thread.start()
    client.settimeout(10)
    client.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode())
    assert client.recv(1024).startswith(b"HTTP/1.1 200")
    client.sendall(hello(b"hello"))
    assert client.recv(1024) == hello(b"hello").upper()
    client.close()
    thread.join(timeout=10)
    srv.close()
    report = broker.report()
    assert report.requests == 1 and report.bytes_up == 11 and report.bytes_down == 11


def test_a_tunnel_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "MAX_UPLOAD_BYTES", 4)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    threading.Thread(target=lambda: srv.accept()[0].recv(1), daemon=True).start()
    broker = EgressBroker(grant(f"127.0.0.1:{port}"))
    client, server = socket.socketpair()
    thread = threading.Thread(target=broker.serve, args=(server,), daemon=True)
    thread.start()
    client.settimeout(10)
    client.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode())
    client.recv(1024)
    client.sendall(hello(b"too much"))
    assert client.recv(1024) == b""  # the broker cut the tunnel
    thread.join(timeout=10)
    srv.close()
    assert any("tunnel over 4 bytes" in n for n in broker.report().notes)


@posix_only  # Windows does not wake a blocked recv on shutdown; the broker never runs there
def test_closing_the_broker_cuts_connections_that_are_still_open() -> None:
    release = threading.Event()

    def never(_conn: socket.socket, _head: bytes) -> bytes:
        release.wait(10)
        return b""

    with raw_server(never) as (port, _):
        broker = EgressBroker(grant(f"127.0.0.1:{port}"))
        result: list[bytes] = []
        thread = threading.Thread(
            target=lambda: result.append(talk(broker, get("/", f"127.0.0.1:{port}"))), daemon=True
        )
        thread.start()
        while broker.report().requests < 1:
            threading.Event().wait(0.01)
        broker.close()
        thread.join(timeout=5)
        release.set()
        assert not thread.is_alive()


def test_the_report_names_what_to_surface() -> None:
    clean = EgressReport(2, 0, 10, 20, (), None)
    assert clean.gaps() is None
    dirty = EgressReport(2, 3, 0, 0, ("address: x",), None, outside=3)
    assert (
        dirty.gaps() == "3 connection(s) outside the network grant were refused; first: address: x"
    )
    assert EgressReport(1, 1, 0, 0, (), None).gaps() is None, "a malformed request is no gap"
    assert "budget" in (EgressReport(1, 1, 0, 0, (), "request budget of 1 reached").gaps() or "")
    assert "cut short" in (EgressReport(1, 0, 0, 0, (), None, truncated=2).gaps() or "")


@posix_only
def test_a_server_serves_connections_handed_over_a_socket_pair() -> None:
    with serve() as api, broker_for(api) as broker:
        server = egress.EgressServer(broker)
        server.start()
        a, b = socket.socketpair()
        control = socket.socket(fileno=server.child_fd)
        try:
            pass_fd(control, b.fileno())
        finally:
            b.close()
        a.settimeout(10)
        a.sendall(get("/health", api.authority))
        data = b""
        while chunk := a.recv(65536):
            data += chunk
        assert status(data) == 200
        a.close()
        report = server.close()
        control.detach()
        assert report.requests == 1


def hand_over(server: egress.EgressServer, raw: bytes) -> socket.socket:
    """Give the server a new connection the way the sandbox's relay does; return the client end."""
    client, theirs = socket.socketpair()
    control = socket.socket(fileno=os.dup(server.child_fd))
    try:
        pass_fd(control, theirs.fileno())
    finally:
        theirs.close()
        control.close()
    client.settimeout(10)
    if raw:
        client.sendall(raw)
    return client


def test_every_request_must_carry_the_runs_secret_when_there_is_one() -> None:
    import base64

    good = "Proxy-Authorization: Basic " + base64.b64encode(b"sarasec:s3cret").decode()
    bad = "Proxy-Authorization: Basic " + base64.b64encode(b"sarasec:guess").decode()
    with serve() as api:
        broker = EgressBroker(grant(api.authority), token="s3cret")
        for extra in ((), (bad,)):
            reply = talk(broker, get("/health", api.authority, *extra))
            assert status(reply) == 407 and b"Proxy-Authenticate" in reply
        assert api.seen == []
        report = broker.report()  # a stranger costs the run nothing and is not its violation
        assert (report.requests, report.refused, report.gaps()) == (0, 0, None)
        assert status(talk(broker, get("/health", api.authority, good))) == 200
        assert api.seen == [("GET", "/health", None)]


def test_a_connection_that_closes_without_a_request_is_not_counted() -> None:
    with serve() as api, broker_for(api) as broker:
        assert talk(broker, b"") == b""
        assert broker.report().refused == 0


def test_only_leaving_the_grant_counts_as_a_gap_not_a_malformed_request() -> None:
    with serve() as api, broker_for(api) as broker:
        assert status(talk(broker, b"NOT HTTP\r\n\r\n")) == 400
        assert broker.report().refused == 1 and broker.report().gaps() is None
        talk(broker, get("/health", "127.0.0.1:1"))
        assert "outside the network grant" in (broker.report().gaps() or "")


def test_a_failure_inside_the_broker_ends_that_connection_not_the_run() -> None:
    with serve() as api:

        def broken(_host: str, _port: int) -> list[str]:
            raise ValueError("resolver bug")

        broker = EgressBroker(grant(api.authority), resolver=broken)
        assert status(talk(broker, get("/health", api.authority))) == 502
        assert broker.report().truncated == 1
        assert status(talk(broker, get("/health", api.authority))) == 502  # still serving


def test_a_server_that_never_started_can_be_closed() -> None:
    with serve() as api, broker_for(api) as broker:
        server = egress.EgressServer(broker)
        assert server.close().requests == 0
        assert server.close().requests == 0


@posix_only
def test_a_descriptor_that_is_not_a_socket_does_not_stop_the_server() -> None:
    with serve() as api, broker_for(api) as broker:
        server = egress.EgressServer(broker)
        server.start()
        read_end, write_end = os.pipe()
        control = socket.socket(fileno=os.dup(server.child_fd))
        pass_fd(control, read_end)
        control.close()
        os.close(read_end)
        os.close(write_end)
        client = hand_over(server, get("/health", api.authority))
        data = b""
        while chunk := client.recv(65536):
            data += chunk
        assert status(data) == 200
        client.close()
        report = server.close()
        assert report.requests == 1 and report.refused == 1


def test_descriptors_above_the_select_limit_are_served() -> None:
    if sys.platform == "win32":
        pytest.skip("descriptor limits are a POSIX concept")
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = 1400
    if hard != resource.RLIM_INFINITY and hard < wanted:
        pytest.skip("cannot raise the open file limit")
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, wanted + 200), hard))
    held: list[int] = []
    try:
        while len(held) < wanted - 2:
            held.append(os.dup(0))
        with serve() as api, broker_for(api) as broker:
            reply = talk(broker, get("/health", api.authority))
        assert status(reply) == 200 and b'"status": "ok"' in reply
        assert broker.report().truncated == 0
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


@posix_only
def test_closing_does_not_wait_for_connections_stuck_in_the_resolver() -> None:
    release = threading.Event()
    with serve() as api:

        def stuck(_host: str, _port: int) -> list[str]:
            release.wait(10)
            return ["127.0.0.1"]

        broker = EgressBroker(grant(api.authority, max_concurrency=8), resolver=stuck)
        server = egress.EgressServer(broker)
        server.start()
        clients = [hand_over(server, get("/health", api.authority)) for _ in range(8)]
        time.sleep(0.5)
        started = time.monotonic()
        server.close()
        elapsed = time.monotonic() - started
        release.set()
        for client in clients:
            client.close()
        assert elapsed < egress.CLOSE_GRACE_S + 1.5


@posix_only
def test_the_server_forgets_finished_connections() -> None:
    with serve() as api, broker_for(api) as broker:
        server = egress.EgressServer(broker)
        server.start()
        for _ in range(5):
            client = hand_over(server, b"")
            client.close()
        deadline = time.monotonic() + 5
        while server._threads and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not server._threads
        server.close()


def _echo_upstream() -> tuple[socket.socket, int]:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def serve_echo() -> None:
        conn, _ = srv.accept()
        with conn:
            while data := conn.recv(1024):
                conn.sendall(data.upper())

    threading.Thread(target=serve_echo, daemon=True).start()
    return srv, srv.getsockname()[1]


def test_bytes_sent_right_behind_a_connect_reach_the_destination() -> None:
    srv, port = _echo_upstream()
    broker = EgressBroker(grant(f"127.0.0.1:{port}"))
    reply = talk(broker, f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode() + hello(b"hello"))
    srv.close()
    assert reply.startswith(b"HTTP/1.1 200") and reply.endswith(hello(b"hello").upper())


def test_a_client_that_finishes_sending_still_gets_the_answer() -> None:
    srv, port = _echo_upstream()
    broker = EgressBroker(grant(f"127.0.0.1:{port}"))
    client, server = socket.socketpair()
    thread = threading.Thread(target=broker.serve, args=(server,), daemon=True)
    thread.start()
    client.settimeout(10)
    client.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode())
    assert client.recv(1024).startswith(b"HTTP/1.1 200")
    client.sendall(hello(b"hello"))
    client.shutdown(socket.SHUT_WR)  # half-close: the answer must still come
    assert client.recv(1024) == hello(b"hello").upper()
    client.close()
    thread.join(timeout=10)
    srv.close()
