"""A synthetic order API on a local port for the dynamic bundle checks (never real data)."""

from __future__ import annotations

import json
import socket
import ssl
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from sarasec.core.egress import EgressBroker

TOKENS = {"Bearer alice-token": "alice", "Bearer bob-token": "bob", "Bearer admin-token": "admin"}
ORDERS = {1: "alice", 2: "bob"}


class Api:
    """The server plus what it saw, so tests can assert on traffic as well as on findings."""

    def __init__(self, vulnerable: bool) -> None:
        self.vulnerable = vulnerable
        self.seen: list[tuple[str, str, str | None]] = []
        self.deleted: list[int] = []
        self.port = 0
        self.redirect_to = ""
        self.slow = False
        self.broken_contract = False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def authority(self) -> str:
        return f"127.0.0.1:{self.port}"


def _handler(api: Api) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            return

        def _reply(self, status: int, body: Any, headers: dict[str, str] | None = None) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _who(self) -> str | None:
            return TOKENS.get(self.headers.get("Authorization", ""))

        def _route(self) -> None:
            who = self._who()
            api.seen.append((self.command, self.path, who))
            if self.path == "/health":
                return self._reply(200, {"status": "ok"})
            if self.path == "/redirect":
                return self._reply(302, {}, {"Location": api.redirect_to})
            if self.path.startswith("/orders/"):
                if who is None:
                    return self._reply(401, {"error": "authentication required"})
                try:
                    order = int(self.path.rsplit("/", 1)[1])
                except ValueError:
                    return self._reply(422, {"error": "bad id"})
                if order not in ORDERS:
                    return self._reply(404, {"error": "no such order"})
                if self.command == "DELETE":
                    if who == "admin":
                        api.deleted.append(order)
                        return self._reply(204, {})
                    return self._reply(403, {"error": "forbidden"})
                if api.vulnerable or who in (ORDERS[order], "admin"):
                    owner: Any = ORDERS[order]
                    if api.broken_contract:
                        owner = 7  # the contract says a string
                    return self._reply(200, {"id": order, "owner": owner})
                return self._reply(404, {"error": "no such order"})
            self._reply(404, {"error": "not found"})

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _route

    return Handler


@contextmanager
def serve(vulnerable: bool = False, *, tls: ssl.SSLContext | None = None) -> Iterator[Api]:
    api = Api(vulnerable)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(api))
    if tls is not None:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    api.port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield api
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@contextmanager
def proxy_for(broker: EgressBroker) -> Iterator[str]:
    """A loopback proxy in front of ``broker``, standing in for the sandbox relay in unit tests."""
    listener = socket.create_server(("127.0.0.1", 0))

    def accept() -> None:
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=broker.serve, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}"
    finally:
        listener.close()
        broker.close()
