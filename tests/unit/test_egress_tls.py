"""Actual TLS sessions, uncooperative clients, and independently verified upstreams."""

from __future__ import annotations

import contextlib
import socket
import ssl
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from api_support import Api, serve
from test_egress import get, grant, status, talk

from sarasec.core import egress
from sarasec.core.egress import EgressBroker
from sarasec.core.egress_tls import EgressTLS


@contextmanager
def tls_api(
    *, trusted: bool = True, certificate_host: str = "127.0.0.1"
) -> Iterator[tuple[Api, EgressBroker]]:
    upstream = EgressTLS([certificate_host])
    with serve(tls=upstream.contexts[certificate_host]) as api:
        identity = EgressTLS(["127.0.0.1"])
        if trusted:
            identity.upstream.load_verify_locations(cadata=upstream.ca_pem.decode())
        broker = EgressBroker(grant(api.authority), tls=identity)
        try:
            yield api, broker
        finally:
            broker.close()


@contextmanager
def https_client(
    broker: EgressBroker, authority: str, *, context: ssl.SSLContext | None = None
) -> Iterator[ssl.SSLSocket]:
    client, server = socket.socketpair()
    worker = threading.Thread(target=broker.serve, args=(server,), daemon=True)
    worker.start()
    client.settimeout(5)
    try:
        client.sendall(f"CONNECT {authority} HTTP/1.1\r\n\r\n".encode())
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            data = client.recv(1)
            assert data, head
            head += data
        assert status(head) == 200, head
        assert broker.tls is not None
        context = context or ssl.create_default_context(cadata=broker.tls.ca_pem.decode())
        with context.wrap_socket(
            client,
            server_hostname=authority.rsplit(":", 1)[0],
            suppress_ragged_eofs=False,  # require close_notify, not an abrupt transport close
        ) as secured:
            yield secured
    finally:
        client.close()
        worker.join(5)
        assert not worker.is_alive()


def request(authority: str, path: str = "/health", *headers: str) -> bytes:
    return (
        f"GET {path} HTTP/1.1\r\nHost: {authority}\r\n" + "\r\n".join(headers) + "\r\n"
    ).encode()


def response(client: ssl.SSLSocket) -> bytes:
    result = b""
    while data := client.recv(65536):
        result += data
    return result


def test_https_forwards_one_request_and_closes_even_if_keepalive_is_requested() -> None:
    with tls_api() as (api, broker):
        with https_client(broker, api.authority) as client:
            client.sendall(request(api.authority, "/health", "Connection: keep-alive\r\n"))
            reply = response(client)
            assert status(reply) == 200 and b'"status": "ok"' in reply
            with contextlib.suppress(OSError):
                client.sendall(request(api.authority, "/second"))
        assert api.seen == [("GET", "/health", None)]
        assert broker.report().requests == 1 and broker.report().gaps() is None


def test_pipelined_https_requests_never_both_reach_the_target() -> None:
    with tls_api() as (api, broker):
        with https_client(broker, api.authority) as client:
            client.sendall(request(api.authority) + request(api.authority, "/second"))
            assert status(response(client)) == 403
        assert api.seen == [] and broker.report().outside == 1


def test_https_and_plain_http_share_the_host_request_budget() -> None:
    with tls_api() as (api, broker), serve() as plain:
        broker.grant = grant(api.authority, plain.authority, max_requests=1)
        with https_client(broker, api.authority) as client:
            client.sendall(request(api.authority))
            assert status(response(client)) == 200
        assert status(talk(broker, get("/health", plain.authority))) == 403
        assert status(talk(broker, f"CONNECT {api.authority} HTTP/1.1\r\n\r\n".encode())) == 403
        assert len(api.seen) == 1 and plain.seen == []
        assert broker.report().requests == 1 and broker.report().stopped


@pytest.mark.parametrize("trusted,hostname", [(False, "127.0.0.1"), (True, "wrong.test")])
def test_upstream_certificate_and_hostname_are_verified(trusted: bool, hostname: str) -> None:
    with tls_api(trusted=trusted, certificate_host=hostname) as (api, broker):
        reply = talk(broker, f"CONNECT {api.authority} HTTP/1.1\r\n\r\n".encode())
        assert status(reply) == 502 and api.seen == []
        assert broker.report().unreachable == 1 and broker.report().gaps()


@pytest.mark.parametrize(
    "raw",
    [
        b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n",
        b"GET https://other.test/ HTTP/1.1\r\nHost: AUTHORITY\r\n\r\n",
        b"CONNECT AUTHORITY HTTP/1.1\r\nHost: AUTHORITY\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: AUTHORITY\r\nUpgrade: websocket\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: AUTHORITY\r\nHost: AUTHORITY\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: AUTHORITY\r\nX-Sarasec-Environment: staging\r\n\r\n",
    ],
)
def test_https_cannot_change_destination_or_upgrade_protocol(raw: bytes) -> None:
    with tls_api() as (api, broker):
        with https_client(broker, api.authority) as client:
            client.sendall(raw.replace(b"AUTHORITY", api.authority.encode()))
            assert status(response(client)) == 403
        assert not api.seen and broker.report().outside == 1


def test_http2_preface_is_refused_even_without_alpn() -> None:
    with tls_api() as (api, broker):
        with https_client(broker, api.authority) as client:
            assert client.selected_alpn_protocol() is None
            client.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            assert status(response(client)) == 403
        assert not api.seen and broker.report().gaps()


@pytest.mark.parametrize("offered,selected", [(["h2"], None), (["h2", "http/1.1"], "http/1.1")])
def test_http2_alpn_is_never_negotiated(offered: list[str], selected: str | None) -> None:
    with tls_api() as (api, broker):
        assert broker.tls is not None
        context = ssl.create_default_context(cadata=broker.tls.ca_pem.decode())
        context.set_alpn_protocols(offered)
        with https_client(broker, api.authority, context=context) as client:
            assert client.selected_alpn_protocol() == selected
            client.sendall(request(api.authority))
            assert status(response(client)) == 200


@pytest.mark.parametrize(
    "fake", [b"GET / HTTP/1.1\r\n\r\n", b"\x16\x03\x03\x00\x01\x01\x17\x03\x03\x00\x03GET"]
)
def test_plaintext_and_forged_tls_records_never_reach_the_target(fake: bytes) -> None:
    with tls_api() as (api, broker):
        opening = f"CONNECT {api.authority} HTTP/1.1\r\n\r\n".encode()
        client, server = socket.socketpair()
        worker = threading.Thread(target=broker.serve, args=(server,), daemon=True)
        worker.start()
        client.settimeout(5)
        try:
            client.sendall(opening)
            assert status(client.recv(4096)) == 200
            client.sendall(fake)
            client.shutdown(socket.SHUT_WR)
            with contextlib.suppress(OSError):
                while client.recv(4096):
                    pass
        finally:
            client.close()
            worker.join(5)
        assert not worker.is_alive()
        assert not api.seen and broker.report().outside == 1


def test_failed_client_handshake_is_visible_and_consumes_a_budget_unit() -> None:
    with tls_api() as (api, broker):
        wrong_ca = EgressTLS(["127.0.0.1"])
        context = ssl.create_default_context(cadata=wrong_ca.ca_pem.decode())
        with pytest.raises(ssl.SSLCertVerificationError):
            with https_client(broker, api.authority, context=context):
                pytest.fail("untrusted broker certificate was accepted")
        assert broker.report().outside == 1 and broker.report().requests == 1 and not api.seen


def test_https_body_limit_and_response_limit_apply(monkeypatch: pytest.MonkeyPatch) -> None:
    with tls_api() as (api, broker):
        monkeypatch.setattr(egress, "MAX_UPLOAD_BYTES", 4)
        with https_client(broker, api.authority) as client:
            client.sendall(
                (
                    f"POST /health HTTP/1.1\r\nHost: {api.authority}\r\n"
                    "Content-Length: 5\r\n\r\n12345"
                ).encode()
            )
            assert status(response(client)) == 403
        assert not api.seen and broker.report().outside == 1
    with tls_api() as (api, broker):
        monkeypatch.setattr(egress, "MAX_DOWNLOAD_BYTES", 4)
        with https_client(broker, api.authority) as client:
            client.sendall(request(api.authority))
            assert response(client) == b""
        assert broker.report().truncated == 1


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="the broker runs on POSIX; Windows shutdown does not wake a blocked socket read",
)
def test_closing_the_broker_interrupts_a_client_tls_handshake() -> None:
    with tls_api() as (api, broker):
        client, server = socket.socketpair()
        worker = threading.Thread(target=broker.serve, args=(server,), daemon=True)
        worker.start()
        client.settimeout(5)
        client.sendall(f"CONNECT {api.authority} HTTP/1.1\r\n\r\n".encode())
        assert status(client.recv(4096)) == 200
        start = time.monotonic()
        broker.close()
        worker.join(2)
        client.close()
        assert not worker.is_alive() and time.monotonic() - start < 2


def test_post_body_is_forwarded_without_pipelined_bytes() -> None:
    with tls_api() as (api, broker):
        with https_client(broker, api.authority) as client:
            client.sendall(
                (
                    f"POST /health HTTP/1.1\r\nHost: {api.authority}\r\n"
                    "Content-Length: 3\r\n\r\nabc"
                ).encode()
            )
            assert status(response(client)) == 200
        assert api.seen == [("POST", "/health", None)] and broker.report().bytes_up == 3


def test_dns_name_is_verified_while_connecting_to_the_checked_ip() -> None:
    hostname = "api.example.test"
    upstream = EgressTLS([hostname])
    identity = EgressTLS([hostname])
    identity.upstream.load_verify_locations(cadata=upstream.ca_pem.decode())
    with serve(tls=upstream.contexts[hostname]) as api:
        authority = f"{hostname}:{api.port}"
        resolved: list[str] = []

        def resolve(host: str, _port: int) -> list[str]:
            resolved.append(host)
            return ["127.0.0.1"]

        broker = EgressBroker(grant(authority), tls=identity, resolver=resolve)
        try:
            with https_client(broker, authority) as client:
                client.sendall(request(authority))
                assert status(response(client)) == 200
            assert resolved == [hostname] and len(api.seen) == 1
        finally:
            broker.close()


def test_a_request_after_the_run_deadline_is_not_forwarded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with tls_api() as (api, broker):
        read_request = egress._read_request

        def read_and_expire(
            client: socket.socket, timeout: float = egress.HEAD_TIMEOUT_S
        ) -> egress._Request:
            head = read_request(client, timeout)
            if isinstance(client, ssl.SSLSocket):
                # Expire after reading headers, before the broker can forward them.
                broker._clock = lambda: broker._deadline + 1
            return head

        monkeypatch.setattr(egress, "_read_request", read_and_expire)
        with https_client(broker, api.authority) as client:
            client.sendall(request(api.authority))
            reply = response(client)
            assert status(reply) == 403
            assert b"budget: time budget reached before HTTPS request" in reply
        assert not api.seen and broker.report().gaps()
