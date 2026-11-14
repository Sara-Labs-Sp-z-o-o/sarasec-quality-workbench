"""Destination-checked, budgeted HTTP for the dynamic checks (standard library only).

The host sandbox cannot filter by destination, so a check that was granted network access has
to keep itself inside the grant, and this module is where it does:

* the target must be named in the grant's host list, in an environment the grant allows, and
  every address its name resolves to must fit that environment (``isolated_test``: loopback or
  private addresses; ``staging``: public addresses; never link-local, metadata, multicast or
  unspecified ones). The name is resolved again for every connection and the connection goes to
  the checked address, so a name that changes its answer cannot move a request elsewhere;
* nothing is sent before those checks passed, redirects are never followed, request and response
  bodies are capped, only the allowed methods are sent, and the request count, the run time and
  consecutive connection failures stop the run, which the check reports as incomplete.

``Proxy`` puts the same guard in front of a third-party client (Schemathesis) that cannot be
trusted to follow these rules itself.
"""

from __future__ import annotations

import contextlib
import http.client
import http.server
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

import _bundle
from _bundle import CheckError

GRANT_VARIABLE = "SARASEC_NETWORK_GRANT"
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
UNSAFE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
ENVIRONMENTS = ("isolated_test", "staging")
MAX_REQUEST_BODY = 16 * 1024
MAX_RESPONSE_BODY = 1024 * 1024
REQUEST_TIMEOUT_S = 10.0
BREAKER_THRESHOLD = 3
MAX_NOTES = 5
_DEFAULT_PORT = {"http": 80, "https": 443}
_CONTROL_PLANE = frozenset(
    ipaddress.ip_address(a)
    for a in (
        "fd00:ec2::254",  # AWS metadata over IPv6
        "168.63.129.16",  # Azure wireserver
        "100.100.100.200",  # Alibaba Cloud metadata
        "192.0.0.192",  # Oracle Cloud metadata
    )
)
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


def refusal(address: str, environment: str) -> str | None:
    """Why an address may not be contacted in this environment, or None."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return "is not an IP address"
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.teredo is not None:
            return "is a Teredo tunnel address"
        embedded = ip.ipv4_mapped or ip.sixtofour
        if embedded is not None:  # judged as the IPv4 address it carries
            ip = embedded
    if (
        ip.is_unspecified
        or ip.is_multicast
        or ip.is_link_local
        or (ip.is_reserved and not ip.is_loopback)  # ::1 sits in a reserved IPv6 block
        or ip in _CONTROL_PLANE
    ):
        return "is a control-plane or non-routable address"
    if environment == "isolated_test":
        if ip.is_loopback or ip.is_private:
            return None
        return "is a public address, and an isolated_test target must be local or private"
    return None if ip.is_global else "is a private or loopback address, and staging must be public"


def resolve(host: str, port: int, environment: str) -> list[str]:
    """Every address of a host, all of which must be allowed; otherwise nothing is contacted."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise Unreachable(f"cannot resolve {_bundle.clean(host, 100)}") from exc
    addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
    if not addresses:
        raise Unreachable(f"cannot resolve {_bundle.clean(host, 100)}")
    for address in addresses:
        why = refusal(address, environment)
        if why:
            raise Refused(f"{_bundle.clean(host, 100)} resolves to {address}, which {why}")
    return addresses


class _Pinned(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, address: str) -> None:
        super().__init__(host, port, timeout=REQUEST_TIMEOUT_S)
        self.address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self.address, self.port), self.timeout)


class _PinnedTLS(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, address: str) -> None:
        super().__init__(
            host, port, timeout=REQUEST_TIMEOUT_S, context=ssl.create_default_context()
        )
        self.address = address

    def connect(self) -> None:
        raw = socket.create_connection((self.address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)  # type: ignore[attr-defined]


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
    ) -> None:
        if environment not in ENVIRONMENTS:
            raise Refused(f"unknown environment {_bundle.clean(environment, 40)!r}")
        if environment not in grant.environments:
            raise Refused(f"environment {environment} is not allowed for network tests")
        if not is_listed(endpoint, grant):
            raise Refused(
                f"{_bundle.clean(endpoint.authority, 100)} is not in network_tests.allowed_hosts"
            )
        self.grant, self.endpoint, self.environment = grant, endpoint, environment
        self.methods = methods
        self.clock = clock
        self.sent = 0
        self.stopped: str | None = None
        self.notes: list[str] = []
        self.strays = 0
        self.refused_methods = 0
        self._failures = 0
        self._resolved = False
        self._lock = threading.Lock()
        self._gate = threading.BoundedSemaphore(grant.max_concurrency)
        self.deadline = clock() + grant.max_duration_seconds
        # Checked before the first request, so a production-like or unknown target is refused
        # without any traffic.
        try:
            resolve(endpoint.host, endpoint.port, environment)
        except Unreachable as exc:
            raise Refused(str(exc)) from exc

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
        if len(body) > MAX_REQUEST_BODY:
            raise Refused(f"request body exceeds {MAX_REQUEST_BODY} bytes")
        self.admit()
        with self._gate:
            try:
                addresses = resolve(self.endpoint.host, self.endpoint.port, self.environment)
            except Unreachable:
                self._failed()
                raise
            except Refused as exc:
                if not self._resolved:
                    raise  # the configured target was never acceptable: a configuration error
                # It was acceptable and no longer is (a changed DNS answer): stop, keep what ran.
                self.stop(f"the target's address changed and was refused: {exc}")
                raise Stopped(self.stopped) from exc
            self._resolved = True
            connection = self._connect(addresses)
            sent = {k: v for k, v in headers.items() if k.lower() not in _HOP_BY_HOP}
            sent["Connection"] = "close"
            try:
                connection.request(
                    method, self.endpoint.prefix + path, body=body or None, headers=sent
                )
                response = connection.getresponse()
                data = response.read(MAX_RESPONSE_BODY + 1)
                reply = Reply(
                    response.status,
                    {k.lower(): v for k, v in response.getheaders()},
                    data[:MAX_RESPONSE_BODY],
                    len(data) > MAX_RESPONSE_BODY,
                )
            except (OSError, http.client.HTTPException) as exc:
                self._failed()
                raise Unreachable(f"request failed: {type(exc).__name__}") from exc
            finally:
                connection.close()
        self._succeeded()
        return reply

    def _connect(self, addresses: list[str]) -> http.client.HTTPConnection:
        """Connect to the first of the already-checked addresses that accepts, in resolver order."""
        for address in addresses:
            connection: http.client.HTTPConnection = (
                _PinnedTLS(self.endpoint.host, self.endpoint.port, address)
                if self.endpoint.scheme == "https"
                else _Pinned(self.endpoint.host, self.endpoint.port, address)
            )
            try:
                connection.connect()
            except OSError:
                connection.close()
                continue
            return connection
        self._failed()
        raise Unreachable("cannot connect to any address of the target")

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


class Proxy:
    """A local forward proxy that lets a third-party client reach only the guarded target."""

    def __init__(self, guard: Guard) -> None:
        self.guard = guard
        handler = _handler(guard)
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def __enter__(self) -> Proxy:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()


def _handler(guard: Guard) -> type[http.server.BaseHTTPRequestHandler]:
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
            parts = urlsplit(self.path)
            endpoint = guard.endpoint
            if (
                parts.scheme != "http"
                or endpoint.scheme != "http"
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
