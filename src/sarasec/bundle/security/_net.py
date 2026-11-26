"""Budgeted HTTP for the dynamic checks, through the host's egress proxy (standard library only).

The host gives a network-granted check no network of its own. The check reaches the egress broker
over the loopback proxy (``SARASEC_EGRESS_PROXY``) or two inherited Windows pipes. The broker
checks the listed host and port, resolves the name, and checks every address against the granted
environment. It uses the checked address for the connection so a new DNS answer cannot move the
request elsewhere.

This module adds what is specific to a check, and what it would still need if the host were
absent: the target must be named in the grant and its environment allowed, only the allowed
methods are sent, request and response bodies and paths are bounded, redirects are never
followed, and the request count, the run time and consecutive connection failures stop the run,
which the check reports as incomplete. A refusal by the host is a configuration error before
anything succeeded, and a stop afterwards (what already ran still counts).

``Proxy`` puts the same guard in front of a third-party client (Schemathesis) that cannot be
trusted to follow these rules itself.
"""

from __future__ import annotations

import base64
import contextlib
import hmac
import http.client
import http.server
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

import _bundle
from _broker_pipe import inherited_client
from _bundle import CheckError

GRANT_VARIABLE = "SARASEC_NETWORK_GRANT"
PROXY_VARIABLE = "SARASEC_EGRESS_PROXY"
LOCAL_PORT_VARIABLE = "SARASEC_EGRESS_LOCAL_PORT"
LOCAL_USER = "sarasec"
ENVIRONMENT_HEADER = "X-Sarasec-Environment"
EGRESS_HEADER = "X-Sarasec-Egress"
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
UNSAFE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
ENVIRONMENTS = ("isolated_test", "staging")
MAX_REQUEST_BODY = 16 * 1024
MAX_RESPONSE_BODY = 1024 * 1024
REQUEST_TIMEOUT_S = 10.0
BREAKER_THRESHOLD = 3
MAX_NOTES = 5
_DEFAULT_PORT = {"http": 80, "https": 443}
_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)
_PATH = re.compile(r"/[^\s#]*")
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


class Refused(CheckError):
    """The configuration would send requests outside the grant; nothing was sent."""


class Stopped(Exception):
    """A budget or the circuit breaker ended the run; what already ran still counts."""


class Unreachable(Exception):
    """One request could not be completed."""


@dataclass(frozen=True)
class Grant:
    environments: tuple[str, ...]
    hosts: tuple[str, ...]
    max_requests: int
    max_duration_seconds: int
    max_concurrency: int


def load_grant() -> Grant:
    raw = os.environ.get(GRANT_VARIABLE)
    if not raw:
        raise Refused("the host granted this check no network access")
    try:
        data = json.loads(raw)
        grant = Grant(
            environments=tuple(str(e) for e in data["environments"]),
            hosts=tuple(str(h).lower() for h in data["hosts"]),
            max_requests=int(data["max_requests"]),
            max_duration_seconds=int(data["max_duration_seconds"]),
            max_concurrency=int(data["max_concurrency"]),
        )
    except (ValueError, KeyError, TypeError) as exc:
        raise Refused("the network grant is malformed") from exc
    if (
        not grant.environments
        or not grant.hosts
        or min(grant.max_requests, grant.max_duration_seconds, grant.max_concurrency) < 1
    ):
        raise Refused("the network grant is malformed")
    return grant


@dataclass(frozen=True)
class Endpoint:
    scheme: str
    host: str
    port: int
    prefix: str

    @property
    def authority(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == _DEFAULT_PORT[self.scheme] else f"{host}:{self.port}"

    @property
    def hostport(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"


def parse_endpoint(url: str) -> Endpoint:
    try:
        parts = urlsplit(url.strip())
        port = parts.port
        host = parts.hostname
    except ValueError as exc:
        raise Refused("base_url is not a valid URL") from exc
    if parts.scheme not in _DEFAULT_PORT or not host:
        raise Refused("base_url must be an http or https URL with a host")
    if parts.username is not None or parts.password is not None:
        raise Refused("base_url must not carry credentials; personas supply them")
    if parts.query or parts.fragment:
        raise Refused("base_url must not carry a query or fragment")
    prefix = parts.path.rstrip("/")
    if prefix and not _PATH.fullmatch(prefix):
        raise Refused("base_url has an unsafe path")
    if port == 0:
        raise Refused("base_url names port 0")
    return Endpoint(
        parts.scheme, host.lower(), _DEFAULT_PORT[parts.scheme] if port is None else port, prefix
    )


def is_listed(endpoint: Endpoint, grant: Grant) -> bool:
    """Whether the grant names this host and port. An entry without a port means the default."""
    for entry in grant.hosts:
        name, sep, port = entry.partition(":")
        try:
            wanted = int(port) if sep else _DEFAULT_PORT[endpoint.scheme]
        except ValueError:
            continue
        if name == endpoint.host and wanted == endpoint.port:
            return True
    return False


@dataclass(frozen=True)
class Reply:
    status: int
    headers: dict[str, str]
    body: bytes
    truncated: bool


class Guard:
    """The grant, the target and the budgets, shared by everything that sends a request."""

    def __init__(
        self,
        grant: Grant,
        endpoint: Endpoint,
        environment: str,
        methods: tuple[str, ...],
        clock: Callable[[], float] = time.monotonic,
        proxy: str | None = None,
        paths: frozenset[str] | None = None,
    ) -> None:
        if environment not in ENVIRONMENTS:
            raise Refused(f"unknown environment {_bundle.clean(environment, 40)!r}")
        if environment not in grant.environments:
            raise Refused(f"environment {environment} is not allowed for network tests")
        if not is_listed(endpoint, grant):
            raise Refused(
                f"{_bundle.clean(endpoint.authority, 100)} is not in network_tests.allowed_hosts"
            )
        try:
            self._pipe = inherited_client()
        except OSError as exc:
            raise Refused(str(exc)) from exc
        self.proxy = (
            _proxy_address(proxy or os.environ.get(PROXY_VARIABLE)) if self._pipe is None else None
        )
        self.paths = paths
        self.completed: dict[str, int] = {}
        self.grant, self.endpoint, self.environment = grant, endpoint, environment
        self.methods = methods
        self.clock = clock
        self.sent = 0
        self.stopped: str | None = None
        self.notes: list[str] = []
        self.strays = 0
        self.refused_methods = 0
        self.dropped_headers = 0
        self._failures = 0
        self._resolved = False
        self._lock = threading.Lock()
        self._gate = threading.BoundedSemaphore(grant.max_concurrency)
        self.deadline = clock() + grant.max_duration_seconds

    def stop(self, why: str) -> None:
        with self._lock:
            self.stopped = self.stopped or why

    def admit(self) -> None:
        with self._lock:
            if self.stopped:
                raise Stopped(self.stopped)
            if self.sent >= self.grant.max_requests:
                self.stopped = f"request budget of {self.grant.max_requests} reached"
            elif self.clock() > self.deadline:
                self.stopped = f"time budget of {self.grant.max_duration_seconds}s reached"
            if self.stopped:
                raise Stopped(self.stopped)
            self.sent += 1

    def _failed(self) -> None:
        with self._lock:
            self._failures += 1
            if self._failures >= BREAKER_THRESHOLD:
                self.stopped = self.stopped or (
                    f"stopped after {BREAKER_THRESHOLD} consecutive connection failures"
                )

    def _succeeded(self) -> None:
        with self._lock:
            self._failures = 0

    def note(self, text: str) -> None:
        with self._lock:
            if len(self.notes) < MAX_NOTES:
                self.notes.append(_bundle.clean(text, 160))

    def exchange(
        self, method: str, path: str, headers: Mapping[str, str], body: bytes = b""
    ) -> Reply:
        """One request to the target. ``path`` is relative to the base URL's own path."""
        if method not in self.methods:
            self.refused_methods += 1
            raise Refused(f"method {_bundle.clean(method, 20)} is not allowed for this check")
        if not _PATH.fullmatch(path):
            raise Refused("request path must start with / and contain no whitespace or #")
        if self.paths is not None and path not in self.paths:
            self.strays += 1
            raise Refused("request path is outside the curated scope")
        if self.paths is not None and body:
            self.strays += 1
            raise Refused("curated requests must not carry a body")
        if len(body) > MAX_REQUEST_BODY:
            raise Refused(f"request body exceeds {MAX_REQUEST_BODY} bytes")
        self.admit()
        with self._gate:
            sent = {
                name: value
                for name, value in headers.items()
                if name.lower() not in _HOP_BY_HOP and name.lower() != ENVIRONMENT_HEADER.lower()
            }
            for name in [k for k, v in sent.items() if _CONTROL.search(k) or _CONTROL.search(v)]:
                del sent[name]  # the host refuses these; Schemathesis probes with a NUL byte
                self.dropped_headers += 1
            sent["Connection"] = "close"
            try:
                with self._response(method, path, sent, body) as response:
                    self._check_marker(response)
                    data = response.read(MAX_RESPONSE_BODY + 1)
                    reply = Reply(
                        response.status,
                        {k.lower(): v for k, v in response.getheaders()},
                        data[:MAX_RESPONSE_BODY],
                        len(data) > MAX_RESPONSE_BODY,
                    )
            except (OSError, http.client.HTTPException) as exc:
                self._interpret(exc)
                raise  # not reached: _interpret always raises
        self._resolved = True
        self._succeeded()
        with self._lock:
            self.completed[path] = self.completed.get(path, 0) + 1
        return reply

    @contextlib.contextmanager
    def _response(
        self, method: str, path: str, headers: dict[str, str], body: bytes
    ) -> Iterator[http.client.HTTPResponse]:
        if self._pipe is not None:
            endpoint = self.endpoint
            target = f"{endpoint.scheme}://{endpoint.hostport}{endpoint.prefix}{path}"
            headers[ENVIRONMENT_HEADER] = self.environment
            with self._pipe.exchange(method, target, headers, body) as response:
                yield response
            return
        connection, target = self._connection(path, headers)
        try:
            connection.request(method, target, body=body or None, headers=headers)
            yield connection.getresponse()
        finally:
            connection.close()

    def _connection(
        self, path: str, headers: dict[str, str]
    ) -> tuple[http.client.HTTPConnection, str]:
        """A connection to the host's egress proxy and the request target to send over it."""
        assert self.proxy is not None
        host, port, login = self.proxy
        endpoint = self.endpoint
        if endpoint.scheme == "https":
            tls = http.client.HTTPSConnection(
                host,
                port,
                timeout=REQUEST_TIMEOUT_S,
                context=ssl.create_default_context(cafile=os.environ.get("SARASEC_EGRESS_CA")),
            )
            tunnel = {ENVIRONMENT_HEADER: self.environment, **login}
            tls.set_tunnel(endpoint.host, endpoint.port, tunnel)
            return tls, endpoint.prefix + path
        headers[ENVIRONMENT_HEADER] = self.environment
        headers.update(login)
        plain = http.client.HTTPConnection(host, port, timeout=REQUEST_TIMEOUT_S)
        return plain, f"http://{endpoint.hostport}{endpoint.prefix}{path}"

    def _check_marker(self, response: http.client.HTTPResponse) -> None:
        marker = response.getheader(EGRESS_HEADER)
        if marker == "refused":
            self._refused(response.reason)
        if marker == "unreachable":
            self._failed()
            raise Unreachable("the host could not reach the target")

    def _interpret(self, exc: Exception) -> None:
        """Turn a failed exchange into the right error. A refused tunnel arrives as an OSError."""
        match = re.match(r"Tunnel connection failed: (\d{3}) (.*)", str(exc), re.S)
        if match:
            if match.group(1) == "502":
                self._failed()
                raise Unreachable("the host could not reach the target") from exc
            self._refused(match.group(2))
        self._failed()
        raise Unreachable(f"request failed: {type(exc).__name__}") from exc

    def _refused(self, reason: str) -> None:
        """The host refused a connection: ``reason`` is ``code: detail``. Always raises."""
        code, _, detail = reason.partition(": ")
        detail = _bundle.clean(detail or code, 200)
        if code == "budget":
            self.stop(detail)
            raise Stopped(self.stopped)
        if code == "address" and self._resolved:
            # It was acceptable and no longer is (a changed DNS answer): stop, keep what ran.
            self.stop(f"the target's address changed and was refused: {detail}")
            raise Stopped(self.stopped)
        if code == "busy":
            self._failed()
            raise Unreachable("the host's connection limit was reached")
        # The configured target was never acceptable: a configuration error.
        raise Refused(f"the host refused the connection ({code}): {detail}")

    def gaps(self) -> list[str]:
        out = []
        if self.stopped:
            out.append(self.stopped)
        if self.strays:
            out.append(f"{self.strays} request(s) to destinations outside the grant were refused")
        if self.refused_methods:
            out.append(f"{self.refused_methods} request(s) with a disallowed method were refused")
        return out

    def summary(self) -> str:
        return (
            f"{self.sent} request(s) to {_bundle.clean(self.endpoint.authority, 100)} "
            f"({self.environment})"
        )

    def altered(self) -> str:
        """What was changed on the way out, for the end of a report (empty when nothing was)."""
        if not self.dropped_headers:
            return ""
        return f"; {self.dropped_headers} header(s) with control characters were not sent"


def _proxy_address(url: str | None) -> tuple[str, int, dict[str, str]]:
    """Host, port and the login header of the egress proxy (empty when it has no login)."""
    if not url:
        raise Refused(
            "the host provided no egress proxy; a network check runs only under the host's "
            f"sandbox ({PROXY_VARIABLE} is not set)"
        )
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError as exc:
        raise Refused("the egress proxy address is malformed") from exc
    if parts.scheme != "http" or not host or not port:
        raise Refused("the egress proxy address is malformed")
    return host, port, _login(parts.username, parts.password)


def _login(user: str | None, password: str | None) -> dict[str, str]:
    if user is None:
        return {}
    secret = f"{unquote(user)}:{unquote(password or '')}".encode()
    return {"Proxy-Authorization": "Basic " + base64.b64encode(secret).decode()}


class Proxy:
    """A local forward proxy that lets a third-party client reach only the guarded target."""

    def __init__(self, guard: Guard, *, http_bridge: bool = False) -> None:
        self.guard = guard
        self._secret = secrets.token_urlsafe(24)  # other local processes can reach the port
        handler = _handler(guard, self._secret, http_bridge=http_bridge)
        try:
            wanted = int(os.environ.get(LOCAL_PORT_VARIABLE) or 0)
            self._server = http.server.ThreadingHTTPServer(("127.0.0.1", wanted), handler)
        except (OSError, ValueError) as exc:
            raise CheckError("cannot start the local proxy for the API tool") from exc
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://{LOCAL_USER}:{self._secret}@127.0.0.1:{self._server.server_address[1]}"

    def __enter__(self) -> Proxy:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()


def _handler(
    guard: Guard, secret: str, *, http_bridge: bool = False
) -> type[http.server.BaseHTTPRequestHandler]:
    wanted = _login(LOCAL_USER, secret)["Proxy-Authorization"].encode()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *_args: object) -> None:
            return

        def _send(
            self, status: int, body: bytes = b"", headers: Mapping[str, str] | None = None
        ) -> None:
            self.send_response(status)
            for name, value in (headers or {}).items():
                if name.lower() not in _HOP_BY_HOP and name.lower() != "content-length":
                    self.send_header(name, value)
            length = (headers or {}).get("content-length") if self.command == "HEAD" else None
            self.send_header("Content-Length", length or str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _abort(self) -> None:
            """Drop the connection without a reply. The client sees a network error and never a
            response this proxy made up, so a refusal cannot turn into a bogus API finding."""
            self.close_connection = True
            with contextlib.suppress(OSError):
                self.connection.shutdown(socket.SHUT_RDWR)

        def _forward(self) -> None:
            given = self.headers.get("Proxy-Authorization", "").encode("latin-1", "replace")
            if not hmac.compare_digest(given, wanted):
                return self._abort()  # not the API tool: it carries the secret in its proxy URL
            parts = urlsplit(self.path)
            endpoint = guard.endpoint
            if (
                parts.scheme != "http"
                or (endpoint.scheme != "http" and not http_bridge)
                or (parts.hostname or "").lower() != endpoint.host
                or (parts.port or 80) != endpoint.port
            ):
                guard.strays += 1
                guard.note(f"refused a request to {_bundle.clean(parts.netloc, 80)}")
                return self._abort()
            if self.command not in guard.methods:
                guard.refused_methods += 1
                return self._abort()
            if "transfer-encoding" in {k.lower() for k in self.headers}:
                guard.note("refused a chunked request body")
                return self._abort()
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._abort()
            if length < 0 or length > MAX_REQUEST_BODY:
                guard.note(f"refused a request body over {MAX_REQUEST_BODY} bytes")
                return self._abort()
            body = self.rfile.read(length) if length else b""
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            if endpoint.prefix and target.startswith(endpoint.prefix):
                target = target[len(endpoint.prefix) :] or "/"
            try:
                reply = guard.exchange(self.command, target, dict(self.headers.items()), body)
            except (Stopped, Refused, Unreachable):
                return self._abort()
            if reply.truncated:
                guard.note(f"dropped a response over {MAX_RESPONSE_BODY} bytes")
                return self._abort()
            self._send(reply.status, reply.body, reply.headers)

    for method in (*SAFE_METHODS, *UNSAFE_METHODS, "TRACE", "CONNECT"):
        setattr(Handler, f"do_{method}", Handler._forward)
    return Handler
