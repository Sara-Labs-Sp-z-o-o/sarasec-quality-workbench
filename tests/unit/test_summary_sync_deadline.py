from __future__ import annotations

import socket
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any

import pytest

from sarasec.core import tcp
from sarasec.core.egress_tls import EgressTLS
from sarasec.remote import client


@pytest.fixture(autouse=True)
def token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SARASEC_SYNC_TOKEN", "1" * 64)


def test_stalled_dns_times_out_without_starting_more_lookups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entered = threading.Event()
    release = threading.Event()
    workers: list[threading.Thread] = []

    def stalled(*_args: object, **_kwargs: object) -> Any:
        workers.append(threading.current_thread())
        entered.set()
        assert release.wait(3)
        raise socket.gaierror("fixture")

    monkeypatch.setattr(socket, "getaddrinfo", stalled)
    # Keep OS trust-store loading out of the deliberately short DNS deadline.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    monkeypatch.setattr(ssl, "create_default_context", lambda: context)
    monkeypatch.setattr(client, "TIMEOUT_S", 0.25)
    destination = client.endpoint("https://coordinator.example", allow_loopback_http=False)
    started = time.monotonic()
    try:
        with pytest.raises(client.SyncError, match="sync timed out"):
            client._exchange(destination, "GET", "/fixture")
        assert entered.is_set()
        assert time.monotonic() - started < 1.5
        with pytest.raises(client.SyncError, match="DNS lookup is still busy"):
            client._exchange(destination, "GET", "/fixture")
        assert len(workers) == 1 and workers[0].daemon
    finally:
        release.set()
        for worker in workers:
            worker.join(timeout=2)
    assert all(not worker.is_alive() for worker in workers)


@contextmanager
def local_server(
    *, slow: bool = False, tls: ssl.SSLContext | None = None
) -> Iterator[tuple[int, list[str]]]:
    requests = []
    stopped = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args: Any) -> None:
            pass

        def do_GET(self) -> None:
            if isinstance(self.connection, ssl.SSLSocket):
                assert self.connection.selected_alpn_protocol() == "http/1.1"
            requests.append(self.headers["Host"])
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2")
                self.send_header("Connection", "close")
                self.end_headers()
                if slow:
                    self.wfile.write(b"[")
                    if not stopped.wait(2):
                        self.wfile.write(b"]")
                else:
                    self.wfile.write(b"[]")
            except OSError:
                pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls:
        tls.set_alpn_protocols(["http/1.1"])
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
    worker.start()
    try:
        yield server.server_port, requests
    finally:
        stopped.set()
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_the_shared_deadline_covers_a_stalled_response(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client, "TIMEOUT_S", 0.25)
    with local_server(slow=True) as (port, requests):
        destination = client.endpoint(f"http://127.0.0.1:{port}", allow_loopback_http=True)
        started = time.monotonic()
        with pytest.raises(client.SyncError, match="sync timed out"):
            client._exchange(destination, "GET", "/fixture")
        assert time.monotonic() - started < 1.5
        assert requests == [f"127.0.0.1:{port}"]


def test_tls_verifies_the_hostname_used_before_address_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host = "coordinator.example"
    server_identity = EgressTLS([host])
    make_context = ssl.create_default_context

    def trusted_context() -> ssl.SSLContext:
        context = make_context()
        context.load_verify_locations(cadata=server_identity.ca_pem.decode())
        return context

    monkeypatch.setattr(ssl, "create_default_context", trusted_context)
    with local_server(tls=server_identity.contexts[host]) as (port, requests):
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda *_args, **_kwargs: [
                (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", port))
            ],
        )
        original = client.endpoint(f"https://{host}", allow_loopback_http=False)
        assert client._exchange(original, "GET", "/fixture") == (200, b"[]")
        separate_port = client.endpoint(f"https://{host}:80", allow_loopback_http=False)
        assert client._exchange(separate_port, "GET", "/fixture") == (200, b"[]")
        wrong = client.endpoint(f"https://wrong.example:{port}", allow_loopback_http=False)
        with pytest.raises(client.SyncError, match="connection failed"):
            client._exchange(wrong, "GET", "/fixture")
        assert requests == [host, f"{host}:80"]


def test_connection_attempts_spend_the_same_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 0.0
    budgets: list[float] = []
    closed: list[bool] = []

    class Unreachable:
        def settimeout(self, timeout: float) -> None:
            budgets.append(timeout)

        def connect(self, _address: tuple[str, int]) -> None:
            nonlocal now
            now += min(0.6, budgets[-1])
            raise TimeoutError

        def close(self) -> None:
            closed.append(True)

    destination = client.endpoint("http://127.0.0.1", allow_loopback_http=True)
    address = (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 80))
    ipv6 = (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("::1", 80, 0, 0))
    monkeypatch.setattr(client, "_addresses", lambda *_: [ipv6, address, address, address])
    monkeypatch.setattr(tcp, "time", SimpleNamespace(monotonic=lambda: now))

    def make_socket(family: socket.AddressFamily, *_: object) -> Unreachable:
        if family == socket.AF_INET6:
            raise OSError("IPv6 unavailable")
        return Unreachable()

    monkeypatch.setattr(tcp, "socket", SimpleNamespace(socket=make_socket))
    with pytest.raises(TimeoutError):
        client._connect(destination, deadline=1.0)
    assert budgets == pytest.approx([1.0, 0.4])
    assert closed == [True, True]
