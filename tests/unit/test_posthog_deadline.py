"""Real local HTTP/TLS responses, including sockets detached by http.client."""

from __future__ import annotations

import http.client
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any

import pytest

from sarasec.cli import signals
from sarasec.core.egress_tls import EgressTLS


@contextmanager
def fixture_response(
    monkeypatch: pytest.MonkeyPatch,
    *,
    tls: bool,
    close: bool,
    slow: str = "none",
) -> Iterator[list[bool]]:
    stop = threading.Event()
    detached: list[bool] = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_: Any) -> None:
            pass

        def do_GET(self) -> None:
            try:
                if slow == "headers":
                    self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Slow: ")
                    pieces = [b"x"] * 12
                    delay = 0.2
                else:
                    self.send_response(200)
                    self.send_header("Connection", "close" if close else "keep-alive")
                    self.send_header("Content-Type", "application/json")
                    if slow == "chunked":
                        self.send_header("Transfer-Encoding", "chunked")
                    else:
                        self.send_header("Content-Length", "2")
                    self.end_headers()
                    if slow == "chunked":
                        # A trickled chunk-size line spans several underlying recv calls.
                        pieces, delay = [b"0"] * 10 + [b"2\r\n[]\r\n0\r\n\r\n"], 0.2
                    elif slow == "body":
                        pieces, delay = [b"[", b"]"], 0.8
                    else:
                        pieces, delay = [b"[]"], 0.0
                for piece in pieces:
                    if stop.wait(delay):
                        return
                    self.wfile.write(piece)
                    self.wfile.flush()
            except OSError:
                pass  # Client deadline shutdown is the expected slow-fixture outcome.

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    identity = EgressTLS(["127.0.0.1"]) if tls else None
    if identity is not None:
        server.socket = identity.contexts["127.0.0.1"].wrap_socket(server.socket, server_side=True)
    https_connection = http.client.HTTPSConnection

    def connection(
        host: str, *, timeout: float, context: ssl.SSLContext
    ) -> http.client.HTTPConnection:
        assert host == "eu.posthog.com"
        conn: http.client.HTTPConnection
        if identity is not None:
            context.load_verify_locations(cadata=identity.ca_pem.decode())
            conn = https_connection(
                "127.0.0.1", server.server_port, timeout=timeout, context=context
            )
        else:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=timeout)
        original = conn.getresponse

        def response() -> http.client.HTTPResponse:
            result = original()
            detached.append(conn.sock is None)
            return result

        monkeypatch.setattr(conn, "getresponse", response)
        return conn

    monkeypatch.setattr(
        signals,
        "http",
        SimpleNamespace(
            client=SimpleNamespace(
                HTTPSConnection=connection,
                HTTPException=http.client.HTTPException,
            )
        ),
    )
    thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
    thread.start()
    try:
        yield detached
    finally:
        stop.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize("tls", [False, True], ids=["http", "tls"])
@pytest.mark.parametrize("close", [False, True], ids=["keepalive", "closing"])
def test_complete_responses_survive_socket_detachment(
    monkeypatch: pytest.MonkeyPatch,
    tls: bool,
    close: bool,
) -> None:
    with fixture_response(monkeypatch, tls=tls, close=close) as detached:
        assert signals._get("eu.posthog.com", "/fixture", "synthetic-token") == b"[]"
    assert detached == [close]


@pytest.mark.parametrize("tls", [False, True], ids=["http", "tls"])
@pytest.mark.parametrize(
    "slow,close",
    [("body", True), ("body", False), ("chunked", True), ("headers", True)],
)
def test_trickled_responses_cannot_extend_the_deadline(
    monkeypatch: pytest.MonkeyPatch,
    tls: bool,
    slow: str,
    close: bool,
) -> None:
    monkeypatch.setattr(signals, "TIMEOUT", 1.0)
    with fixture_response(monkeypatch, tls=tls, close=close, slow=slow) as detached:
        start = time.monotonic()
        with pytest.raises(signals.FetchError):
            signals._get("eu.posthog.com", "/fixture", "synthetic-token")
        elapsed = time.monotonic() - start
        assert elapsed < 1.45, f"1s response deadline overran to {elapsed:.2f}s"
    if slow != "headers":
        assert detached == [close]
