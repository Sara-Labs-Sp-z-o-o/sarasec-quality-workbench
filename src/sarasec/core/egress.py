"""Host-enforced network egress for plugin checks.

A plugin check that was granted network access (see :mod:`sarasec.core.netgrant`) never gets
a network of its own. The sandbox leaves it nothing but a loopback relay that hands every
connection to this broker, which runs in the host process, outside the plugin's control. The
broker is an HTTP forward proxy (plain requests, and ``CONNECT`` for TLS) and enforces the grant
for every connection, however the plugin behaves:

* the destination must be one of the granted hosts and ports; an entry without a port means the
  default ports 80 and 443;
* the name is resolved here, every address it resolves to must fit the environments the grant
  allows (``isolated_test``: loopback or private; ``staging``: public; never link-local, cloud
  metadata, multicast, unspecified or tunnel addresses), and the connection goes to the checked
  address, so a name that changes its answer cannot move a request elsewhere;
* the request count, the run time and the concurrency are budgeted, request heads and bodies
  and every transfer are capped, redirects are never followed (a redirect target is just another
  connection that has to pass these checks) and nothing is sent upstream before the checks passed.

A ``CONNECT`` is terminated with a per-command CA. It carries exactly one HTTP/1.x request;
the host validates and forwards that request over independently verified upstream TLS, then
closes both sides. Pipelined bytes are never forwarded. HTTP/2, nested CONNECT and protocol
upgrades are not supported. The CONNECT reservation consumes one request unit even if TLS or
the inner request fails, so repeated failed attempts cannot bypass the budget. A request whose
target cannot be reached is a gap unless listed in ``network_tests.unreachable_hosts``.

On macOS the relay has to listen on the host's loopback, where another local process could reach
it, so every request must carry the run's secret (``Proxy-Authorization``, handed to the plugin
in ``SARASEC_EGRESS_PROXY``); a request without it is dropped and costs the run nothing.

A refusal answers with a status line that starts with the reason code (``403 not_listed: ...``)
and ``X-Sarasec-Egress: refused``. The plugin cannot talk its way past the broker: it has no other
route out (see :func:`sarasec.core.executor.run_command`).
"""

from __future__ import annotations

import base64
import contextlib
import errno
import hmac
import http.client
import io
import ipaddress
import os
import re
import selectors
import socket
import ssl
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from typing import Protocol, cast
from urllib.parse import urlsplit

from sarasec.core.egress_tls import EgressTLS
from sarasec.core.netgrant import NetworkGrant

PROXY_VARIABLE = "SARASEC_EGRESS_PROXY"
LOCAL_PORT_VARIABLE = "SARASEC_EGRESS_LOCAL_PORT"
TOKEN_VARIABLE = "SARASEC_EGRESS_TOKEN"
PROXY_USER = "sarasec"
ENVIRONMENT_HEADER = "x-sarasec-environment"
ENVIRONMENTS = ("isolated_test", "staging")
MAX_HEAD_BYTES = 16 * 1024
MAX_UPLOAD_BYTES = 1024 * 1024
MAX_DOWNLOAD_BYTES = 16 * 1024 * 1024
MAX_PIPE_REQUEST_BYTES = MAX_HEAD_BYTES + 4 + MAX_UPLOAD_BYTES
HEAD_TIMEOUT_S = 10.0
CONNECT_TIMEOUT_S = 10.0
IDLE_TIMEOUT_S = 30.0
MAX_SESSIONS = 64
MAX_NOTES = 5
CLOSE_GRACE_S = 2.0
_OUTSIDE = frozenset({"not_listed", "address", "environment", "limit", "protocol"})
_CHUNK = 65536
_DEFAULT_PORTS = (80, 443)
_CONTROL_PLANE = frozenset(
    ipaddress.ip_address(a)
    for a in (
        "fd00:ec2::254",  # AWS metadata over IPv6
        "168.63.129.16",  # Azure wireserver
        "100.100.100.200",  # Alibaba Cloud metadata
        "192.0.0.192",  # Oracle Cloud metadata
    )
)
_NEVER = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",  # "this network"
        "fec0::/10",  # deprecated site-local space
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
        "upgrade",
        "expect",
        "host",
        ENVIRONMENT_HEADER,
    }
)
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_TARGET = re.compile(r"[\x21-\x7e]+")
_AUTHORITY = re.compile(r"([A-Za-z0-9.-]{1,253}):(\d{1,5})")
_LENGTH = re.compile(r"\d{1,12}")
_PIPE_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?\r\n")
_CHUNKED_OWS = re.compile(rb"^(transfer-encoding:[ \t]*chunked)[ \t]+(?=\r?$)", re.I | re.M)


class Refusal(Exception):
    """A request the grant does not allow. ``code`` is the stable reason the plugin sees."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class UpstreamError(Exception):
    """The destination was allowed but could not be reached."""


class Unauthorized(Exception):
    """A request without the run's secret: not the run's own plugin, so it is not counted."""


class _Idle(Exception):
    """A connection that closed before sending anything; there is nothing to answer or count."""


class _Client(Protocol):
    def recv(self, size: int, /) -> bytes: ...
    def sendall(self, data: bytes, /) -> None: ...
    def settimeout(self, seconds: float, /) -> None: ...


class _PipeExchange:
    """An already bounded HTTP exchange received on a private pipe."""

    def __init__(self, request: bytes) -> None:
        self.request = io.BytesIO(request)
        self.response = io.BytesIO()

    def recv(self, size: int, /) -> bytes:
        return self.request.read(size)

    def sendall(self, data: bytes, /) -> None:
        self.response.write(data)

    def settimeout(self, seconds: float, /) -> None:
        pass  # Both sides of this exchange are already in memory.


class _ResponseBytes(io.BytesIO):
    def makefile(self, mode: str) -> io.BytesIO:
        return self


def _final_pipe_response(data: bytes, method: str) -> bytes | None:
    offset = 0
    for _ in range(16):  # Bound the number of intermediate replies we parse.
        status = _PIPE_STATUS.match(data, offset)
        end = data.find(b"\r\n\r\n", offset)
        if status is None or end < 0 or status[1] == b"101":
            return None
        if status[1] >= b"200":
            break
        offset = end + 4
    else:
        return None

    # Normalize permitted trailing whitespace that HTTPResponse treats as part of the token.
    header = _CHUNKED_OWS.sub(rb"\1", data[offset:end])
    final = header + data[end:]
    source = _ResponseBytes(final)
    # HTTPResponse only uses makefile on the supplied connection.
    with http.client.HTTPResponse(cast(socket.socket, source), method=method) as response:
        try:
            response.begin()
            encodings = response.headers.get_all("Transfer-Encoding", [])
            if encodings and (len(encodings) != 1 or not response.chunked):
                return None  # Only framing actually understood by HTTPResponse is accepted.
            if response.chunked and not final.endswith(b"\r\n\r\n"):
                return None
            response.read()  # Checks declared lengths and chunk boundaries on bounded data.
        except (OSError, http.client.HTTPException, ValueError, OverflowError):
            return None
    return final


@dataclass(frozen=True)
class EgressReport:
    """What the broker did for one run."""

    requests: int  # admitted HTTP requests; CONNECT reserves exactly one HTTPS request
    refused: int
    bytes_up: int
    bytes_down: int
    notes: tuple[str, ...]
    stopped: str | None
    outside: int = 0  # refusals for leaving the grant: not listed, bad address, environment, caps
    truncated: int = 0  # responses or requests that were cut short or lost
    unreachable: int = 0  # requests whose target could not be reached (and were not expected to)

    def gaps(self) -> str | None:
        """Why the run cannot count as complete (it left the grant, hit a budget or lost data)."""
        parts = []
        if self.outside:
            first = f"; first: {self.notes[0]}" if self.notes else ""
            parts.append(
                f"{self.outside} connection(s) outside the network grant were refused{first}"
            )
        if self.stopped:
            parts.append(f"the host stopped further traffic: {self.stopped}")
        if self.truncated:
            parts.append(f"{self.truncated} response(s) or request(s) were cut short by the host")
        if self.unreachable:
            parts.append(f"{self.unreachable} request(s) could not reach their target")
        return "; ".join(parts) or None


def address_refusal(address: str, environment: str) -> str | None:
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
    if any(ip in net for net in _NEVER if net.version == ip.version) or (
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


def refusal_in(address: str, environments: Iterable[str]) -> str | None:
    """None when the address fits at least one of the environments, else why not."""
    reasons: list[str] = []
    for environment in environments:
        why = address_refusal(address, environment)
        if why is None:
            return None
        reasons.append(why)
    return reasons[0] if reasons else "fits no allowed environment"


def is_listed(
    host: str, port: int, hosts: Iterable[str], *, default_ports: tuple[int, ...] = _DEFAULT_PORTS
) -> bool:
    """Whether the grant names this host and port, using the transport's default ports."""
    for entry in hosts:
        name, sep, wanted = entry.lower().partition(":")
        if name != host:
            continue
        if not sep:
            if port in default_ports:
                return True
            continue
        if wanted.isdigit() and int(wanted) == port:
            return True
    return False


def resolve(host: str, port: int) -> list[str]:
    """Every address of a host, in resolver order. Raises OSError when there is none."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
    if not addresses:
        raise OSError(f"no address for {host}")
    return addresses


def _printable(text: str, limit: int = 100) -> str:
    return "".join(c if " " <= c <= "~" else "?" for c in text)[:limit]


@dataclass(frozen=True)
class _Request:
    method: str
    target: str
    headers: tuple[tuple[str, str], ...]
    leftover: bytes

    def header(self, name: str) -> str | None:
        values = [v for k, v in self.headers if k == name]
        return values[0] if values else None


def _read_request(client: _Client, timeout: float = HEAD_TIMEOUT_S) -> _Request:
    buffer = b""
    deadline = time.monotonic() + timeout
    while b"\r\n\r\n" not in buffer:
        if len(buffer) > MAX_HEAD_BYTES:
            raise Refusal("bad_request", f"request head exceeds {MAX_HEAD_BYTES} bytes")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Refusal("bad_request", "request head not received in time")
        client.settimeout(remaining)
        try:
            data = client.recv(_CHUNK)
        except (TimeoutError, OSError) as exc:
            raise Refusal("bad_request", "request head not received") from exc
        if not data:
            if not buffer:
                raise _Idle
            raise Refusal("bad_request", "connection closed inside a request")
        buffer += data
    head, _, leftover = buffer.partition(b"\r\n\r\n")
    if len(head) > MAX_HEAD_BYTES:
        raise Refusal("bad_request", f"request head exceeds {MAX_HEAD_BYTES} bytes")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if parts == ["PRI", "*", "HTTP/2.0"]:
        raise Refusal("protocol", "HTTP/2 is not supported")
    if len(parts) != 3 or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
        raise Refusal("bad_request", "not an HTTP/1.x request line")
    method, target, _version = parts
    if not _TOKEN.fullmatch(method) or not _TARGET.fullmatch(target):
        raise Refusal("bad_request", "malformed request line")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if line[:1] in (" ", "\t"):
            raise Refusal("bad_request", "folded header lines are not accepted")
        name, sep, value = line.partition(":")
        if not sep or not _TOKEN.fullmatch(name) or "\r" in value or "\n" in value or "\0" in value:
            raise Refusal("bad_request", f"malformed header line: {_printable(line, 60)!r}")
        headers.append((name.lower(), value.strip(" \t")))
    return _Request(method, target, tuple(headers), leftover)


@dataclass(frozen=True)
class _Target:
    host: str
    port: int
    tunnel: bool
    origin: str  # request target for the upstream; empty for a tunnel
    secure: bool = False  # direct upstream TLS for an inherited pipe request


def _parse_target(request: _Request, *, pipe: bool = False) -> _Target:
    if pipe and (request.method.upper() == "CONNECT" or request.header("upgrade") is not None):
        raise Refusal("protocol", "pipe requests do not support tunnels or upgrades")
    if request.method == "CONNECT":
        match = _AUTHORITY.fullmatch(request.target)
        if match is None or not 0 < int(match.group(2)) < 65536:
            raise Refusal("bad_request", "CONNECT needs a host:port target")
        return _Target(match.group(1).lower(), int(match.group(2)), True, "")
    url = request.target.lower()
    secure = pipe and url.startswith("https://")
    if not secure and not url.startswith("http://"):
        raise Refusal(
            "bad_request", "send plain HTTP as an absolute http:// URL and use CONNECT for TLS"
        )
    try:
        parts = urlsplit(request.target)
        port = parts.port
        host = parts.hostname
    except ValueError as exc:
        raise Refusal("bad_request", "malformed target URL") from exc
    if not host or "@" in parts.netloc or parts.fragment or "#" in request.target:
        raise Refusal("bad_request", "target URL has no host, credentials or a fragment")
    if port == 0:
        raise Refusal("bad_request", "target names port 0")
    origin = (parts.path or "/") + (f"?{parts.query}" if "?" in request.target else "")
    default_port = 443 if secure else 80
    return _Target(host.lower(), default_port if port is None else port, False, origin, secure)


def _forward_head(request: _Request, target: _Target, length: int) -> bytes:
    default_port = 443 if target.secure else 80
    authority = target.host if target.port == default_port else f"{target.host}:{target.port}"
    lines = [f"{request.method} {target.origin} HTTP/1.1", f"Host: {authority}"]
    for name, value in request.headers:
        if name in _HOP_BY_HOP or name in ("content-length", "transfer-encoding"):
            continue
        lines.append(f"{name}: {value}")
    if length or request.method in ("POST", "PUT", "PATCH"):
        lines.append(f"Content-Length: {length}")
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def _body_length(request: _Request) -> int:
    if any(name == "transfer-encoding" for name, _ in request.headers):
        raise Refusal("bad_request", "chunked request bodies are not supported")
    lengths = {v for k, v in request.headers if k == "content-length"}
    if not lengths:
        return 0
    if len(lengths) != 1:
        raise Refusal("bad_request", "conflicting Content-Length headers")
    (raw,) = lengths
    if not _LENGTH.fullmatch(raw):
        raise Refusal("bad_request", "malformed Content-Length")
    if int(raw) > MAX_UPLOAD_BYTES:
        raise Refusal("limit", f"request body exceeds {MAX_UPLOAD_BYTES} bytes")
    return int(raw)


class EgressBroker:
    """Enforces one network grant for one run. Safe to call from many threads."""

    def __init__(
        self,
        grant: NetworkGrant,
        *,
        token: str | None = None,
        tls: EgressTLS | None = None,
        clock: Callable[[], float] = time.monotonic,
        resolver: Callable[[str, int], list[str]] = resolve,
    ) -> None:
        self.grant = grant
        self.tls = tls
        self.token = token  # when set, every request must carry it (see the module docstring)
        self._clock = clock
        self._resolver = resolver
        self._lock = threading.Lock()
        self._gate = threading.BoundedSemaphore(grant.max_concurrency)
        self._deadline = clock() + grant.max_duration_seconds
        self._admitted = 0
        self._refused = 0
        self._outside = 0
        self._truncated = 0
        self._unreachable = 0
        self._up = 0
        self._down = 0
        self._stopped: str | None = None
        self._notes: list[str] = []
        self._open: set[socket.socket] = set()
        self._closed = False

    def report(self) -> EgressReport:
        with self._lock:
            return EgressReport(
                self._admitted,
                self._refused,
                self._up,
                self._down,
                tuple(self._notes),
                self._stopped,
                self._outside,
                self._truncated,
                self._unreachable,
            )

    def close(self) -> None:
        """Cut every connection that is still open.

        Sockets are only shut down here, never closed: the thread that owns one closes it, and
        closing it under a waiting selector can swallow the wake-up (epoll forgets a closed fd).
        """
        with self._lock:
            self._closed = True
            sockets = list(self._open)
        for sock in sockets:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)

    def _track(self, sock: socket.socket) -> None:
        with self._lock:
            if self._closed:
                sock.close()
                raise UpstreamError("the run has ended")
            self._open.add(sock)

    def _untrack(self, sock: socket.socket) -> None:
        with self._lock:
            self._open.discard(sock)

    def _note(self, text: str) -> None:
        with self._lock:
            if len(self._notes) < MAX_NOTES:
                self._notes.append(_printable(text, 160))

    def _count(self, up: int, down: int) -> None:
        with self._lock:
            self._up += up
            self._down += down

    def _admit(self) -> None:
        with self._lock:
            if self._stopped is None:
                if self._admitted >= self.grant.max_requests:
                    self._stopped = f"request budget of {self.grant.max_requests} reached"
                elif self._clock() > self._deadline:
                    self._stopped = f"time budget of {self.grant.max_duration_seconds}s reached"
            if self._stopped is not None:
                raise Refusal("budget", self._stopped)
            self._admitted += 1

    def _run_over(self) -> bool:
        return self._clock() > self._deadline

    def serve(self, client: socket.socket) -> None:
        """Handle one connection from the sandbox: one proxied request or one tunnel."""
        try:
            self._track(client)
        except UpstreamError:
            return  # the run has ended; _track closed the connection
        try:
            self._handle(client, lambda: self._serve(client))
        finally:
            self._untrack(client)
            client.close()

    def exchange_pipe(self, request: bytes, upstream_tls: ssl.SSLContext) -> bytes:
        """Handle one complete HTTP request from a private inherited pipe."""
        if not upstream_tls.check_hostname or upstream_tls.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("the broker pipe requires verified upstream TLS")
        client = _PipeExchange(request)
        self._handle(client, lambda: self._serve_pipe(client, len(request), upstream_tls))
        return client.response.getvalue()

    def _handle(self, client: _Client, exchange: Callable[[], None]) -> None:
        try:
            try:
                exchange()
            except _Idle:
                pass
            except Unauthorized:
                self._reply(client, 407, "proxy authentication required", authenticate=True)
            except Refusal as refusal:
                self._refuse(client, refusal)
            except UpstreamError as exc:
                self._reply(client, 502, f"upstream: {exc}", marker="unreachable")
        except OSError:
            pass
        except Exception as exc:  # noqa: BLE001 - one broken connection must not end the run
            self._cut(f"internal error: {type(exc).__name__}")
            with contextlib.suppress(OSError):
                self._reply(client, 502, "upstream: internal error", marker="unreachable")

    def reject(self, code: str, detail: str) -> None:
        """Count a connection that was dropped before it could be served."""
        with self._lock:
            self._refused += 1
            if code in _OUTSIDE:
                self._outside += 1
        self._note(f"{code}: {detail}")

    def lose_pipe_response(self) -> None:
        """The pipe closed before the client could receive the response."""
        self._cut("broker pipe response could not be delivered")

    def _refuse(self, client: _Client, refusal: Refusal) -> None:
        self.reject(refusal.code, refusal.detail)
        status = {"busy": 503, "bad_request": 400}.get(refusal.code, 403)
        self._reply(client, status, f"{refusal.code}: {refusal.detail}", marker="refused")

    def _lost_target(self, note: str) -> None:
        """An allowed target could not be reached: the exchange verified nothing."""
        with self._lock:
            if self._closed:
                return  # the run was ended on purpose
            self._unreachable += 1
        self._note(note)

    def _cut(self, note: str) -> None:
        """Data was lost or cut short on the way: the run cannot count as complete."""
        with self._lock:
            self._truncated += 1
        self._note(note)

    def _authenticate(self, request: _Request) -> None:
        if self.token is None:
            return
        wanted = base64.b64encode(f"{PROXY_USER}:{self.token}".encode()).decode()
        given = request.header("proxy-authorization") or ""
        if not hmac.compare_digest(given.encode("latin-1"), f"Basic {wanted}".encode()):
            raise Unauthorized

    def _reply(
        self,
        client: _Client,
        status: int,
        reason: str,
        *,
        marker: str | None = None,
        authenticate: bool = False,
    ) -> None:
        phrase = _printable(reason, 200)
        body = (phrase + "\n").encode("ascii")
        head = f"HTTP/1.1 {status} {phrase}\r\n"
        if marker:
            head += f"X-Sarasec-Egress: {marker}\r\n"
        if authenticate:
            head += 'Proxy-Authenticate: Basic realm="sarasec"\r\n'
        head += (
            f"Content-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        )
        client.settimeout(HEAD_TIMEOUT_S)
        client.sendall(head.encode("ascii") + body)

    def _serve(self, client: socket.socket) -> None:
        request = _read_request(client)
        target, environments = self._authorize(request)
        length = 0 if target.tunnel else _body_length(request)
        with self._upstream(target, environments) as upstream:
            if target.tunnel:
                self._https(client, upstream, target, request)
            else:
                body = self._read_body(client, request.leftover, length)
                self._forward(upstream, client, target, request, body)

    def _serve_pipe(self, client: _PipeExchange, size: int, upstream_tls: ssl.SSLContext) -> None:
        if not 0 < size <= MAX_PIPE_REQUEST_BYTES:
            raise Refusal("limit", "invalid pipe request size")
        request = _read_request(client)
        target, environments = self._authorize(request, pipe=True)
        length = _body_length(request)
        if len(request.leftover) > length:
            raise Refusal("protocol", "only one request is allowed in a pipe frame")
        try:
            body = self._read_body(client, request.leftover, length)
        except Refusal as refusal:
            self._cut(refusal.detail)
            raise
        if client.recv(1):
            raise Refusal("protocol", "only one request is allowed in a pipe frame")
        with self._upstream(target, environments) as upstream, contextlib.ExitStack() as stack:
            if target.secure:
                upstream = stack.enter_context(
                    self._verified_upstream(upstream, upstream_tls, target)
                )
            if self._run_over():
                self._cut("time budget reached before sending a pipe request")
                raise Refusal("budget", "time budget reached before sending a pipe request")
            try:
                received_all = self._forward(upstream, client, target, request, body)
            except OSError as exc:
                self._cut("pipe exchange failed; response or request cut short")
                client.response.truncate(0)
                client.response.seek(0)
                raise UpstreamError("upstream pipe exchange failed") from exc
            if received_all:
                final = _final_pipe_response(client.response.getvalue(), request.method)
                if final is not None:
                    client.response = io.BytesIO(final)
                    return
                self._cut("upstream closed before sending a complete HTTP response")
            client.response.truncate(0)
            client.response.seek(0)
            raise UpstreamError("upstream pipe response was cut short")

    def _authorize(
        self, request: _Request, *, pipe: bool = False
    ) -> tuple[_Target, tuple[str, ...]]:
        self._authenticate(request)
        target = _parse_target(request, pipe=pipe)
        environments = self._environments(request)
        if not is_listed(target.host, target.port, self.grant.hosts):
            raise Refusal("not_listed", f"{target.host}:{target.port} is not in allowed_hosts")
        if target.tunnel and (self.tls is None or target.host not in self.tls.contexts):
            raise Refusal("protocol", "HTTPS requires host TLS inspection")
        return target, environments

    @contextlib.contextmanager
    def _upstream(self, target: _Target, environments: tuple[str, ...]) -> Iterator[socket.socket]:
        self._admit()
        if not self._gate.acquire(timeout=HEAD_TIMEOUT_S):
            raise Refusal("busy", "too many concurrent connections")
        try:
            try:
                upstream = self._connect(target, environments)
            except UpstreamError as exc:
                if not is_listed(target.host, target.port, self.grant.unreachable_hosts):
                    self._lost_target(str(exc))
                raise
            self._track_upstream(upstream)
            try:
                yield upstream
            finally:
                self._untrack(upstream)
                upstream.close()
        finally:
            self._gate.release()

    def _forward(
        self,
        upstream: socket.socket,
        client: _Client,
        target: _Target,
        request: _Request,
        body: bytes,
    ) -> bool:
        upstream.sendall(_forward_head(request, target, len(body)) + body)
        self._count(len(body), 0)
        return self._relay_response(upstream, client)

    def _environments(self, request: _Request) -> tuple[str, ...]:
        claimed = request.header(ENVIRONMENT_HEADER)
        if claimed is None:
            return self.grant.environments
        if claimed not in self.grant.environments:
            raise Refusal("environment", f"environment {_printable(claimed, 40)} is not granted")
        return (claimed,)  # a plugin may narrow its own authority, never widen it

    def _track_upstream(self, upstream: socket.socket) -> None:
        try:
            self._track(upstream)
        except UpstreamError:
            upstream.close()
            raise

    def _connect(self, target: _Target, environments: tuple[str, ...]) -> socket.socket:
        try:
            addresses = self._resolver(target.host, target.port)
        except OSError as exc:
            raise UpstreamError(f"cannot resolve {_printable(target.host, 60)}") from exc
        for address in addresses:
            why = refusal_in(address, environments)
            if why is not None:
                raise Refusal(
                    "address", f"{_printable(target.host, 60)} resolves to {address}, which {why}"
                )
        for address in addresses:
            with contextlib.suppress(OSError):
                return self._dial(address, target.port)
        raise UpstreamError("cannot connect to any address of the target")

    def _dial(self, address: str, port: int) -> socket.socket:
        """Connect without blocking for good, so ending the run can interrupt a slow connect."""
        sock = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET)
        self._track(sock)  # raises (and closes) once the run has ended
        try:
            sock.setblocking(False)
            code = sock.connect_ex((address, port))
            if code not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK):
                raise OSError(code, os.strerror(code))
            deadline = time.monotonic() + CONNECT_TIMEOUT_S
            with selectors.DefaultSelector() as selector:
                selector.register(sock, selectors.EVENT_WRITE)
                while code:
                    if self._closed or time.monotonic() > deadline:
                        raise OSError(errno.ETIMEDOUT, "connect interrupted")
                    if selector.select(0.25):
                        code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                        if code:
                            raise OSError(code, os.strerror(code))
                        break
            sock.setblocking(True)
        except OSError:
            self._untrack(sock)
            sock.close()
            raise
        return sock

    def _read_body(self, client: _Client, leftover: bytes, length: int) -> bytes:
        body = leftover[:length]
        while len(body) < length:
            if self._run_over():
                raise Refusal("budget", "time budget reached while reading a request body")
            client.settimeout(min(HEAD_TIMEOUT_S, max(0.01, self._deadline - self._clock())))
            try:
                data = client.recv(min(_CHUNK, length - len(body)))
            except OSError as exc:
                raise Refusal("bad_request", "request body not received") from exc
            if not data:
                raise Refusal("bad_request", "request body ended early")
            body += data
        return body

    def _relay_response(self, upstream: socket.socket, client: _Client) -> bool:
        total = 0
        with selectors.DefaultSelector() as selector:
            selector.register(upstream, selectors.EVENT_READ)
            while not self._run_over():
                pending = isinstance(upstream, ssl.SSLSocket) and upstream.pending() > 0
                wait = min(IDLE_TIMEOUT_S, max(0.01, self._deadline - self._clock()))
                if not pending and not selector.select(wait):
                    self._cut("upstream went silent; response cut short")
                    return False
                data = upstream.recv(_CHUNK)
                if not data:
                    return True
                total += len(data)
                if total > MAX_DOWNLOAD_BYTES:
                    self._cut(f"response over {MAX_DOWNLOAD_BYTES} bytes cut short")
                    return False
                self._count(0, len(data))
                client.settimeout(HEAD_TIMEOUT_S)
                client.sendall(data)
        self._cut("time budget reached during a response; response cut short")
        return False

    @contextlib.contextmanager
    def _tls_socket(
        self, sock: socket.socket, context: ssl.SSLContext, host: str | None = None
    ) -> Iterator[ssl.SSLSocket]:
        # wrap_socket detaches sock's fd. Transfer tracking under the shutdown lock so
        # cancellation can always interrupt handshakes as well as application reads.
        with self._lock:
            if self._closed:
                raise UpstreamError("the run has ended")
            secured = context.wrap_socket(
                sock,
                server_side=host is None,
                server_hostname=host,
                do_handshake_on_connect=False,
            )
            self._open.discard(sock)
            self._open.add(secured)
        handshaken = False
        try:
            secured.settimeout(min(HEAD_TIMEOUT_S, max(0.01, self._deadline - self._clock())))
            secured.do_handshake()
            handshaken = True
            if secured.selected_alpn_protocol() not in (None, "http/1.1"):
                raise ssl.SSLError("only HTTP/1.1 is supported")
            yield secured
        finally:
            if handshaken:
                # Send close_notify before closing the transport. Otherwise TLS 1.3
                # clients can fail while processing post-handshake messages at EOF.
                # Keep the socket tracked, and never wait beyond a short close grace.
                with contextlib.suppress(OSError):
                    secured.settimeout(
                        min(CLOSE_GRACE_S, max(0.01, self._deadline - self._clock()))
                    )
                    secured.unwrap().close()
            self._untrack(secured)
            secured.close()

    @contextlib.contextmanager
    def _verified_upstream(
        self, upstream: socket.socket, context: ssl.SSLContext, target: _Target
    ) -> Iterator[ssl.SSLSocket]:
        with contextlib.ExitStack() as stack:
            try:
                remote = stack.enter_context(self._tls_socket(upstream, context, target.host))
            except OSError as exc:
                if not is_listed(target.host, target.port, self.grant.unreachable_hosts):
                    self._lost_target("upstream TLS verification or handshake failed")
                raise UpstreamError("upstream TLS verification or handshake failed") from exc
            yield remote

    def _https(
        self, client: socket.socket, upstream: socket.socket, target: _Target, outer: _Request
    ) -> None:
        assert self.tls is not None
        # No early bytes are allowed after CONNECT; TLS begins after the 200 response.
        if outer.leftover:
            raise Refusal("protocol", "send TLS only after the CONNECT response")
        with contextlib.ExitStack() as stack:
            remote = stack.enter_context(
                self._verified_upstream(upstream, self.tls.upstream, target)
            )
            client.settimeout(HEAD_TIMEOUT_S)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            try:
                local = stack.enter_context(
                    self._tls_socket(client, self.tls.contexts[target.host])
                )
            except OSError:
                self.reject("protocol", "client TLS handshake failed")
                return
            try:
                request = _read_request(
                    local, min(HEAD_TIMEOUT_S, max(0.01, self._deadline - self._clock()))
                )
                origin = self._https_target(request, target)
                length = _body_length(request)
                if len(request.leftover) > length:
                    raise Refusal("protocol", "only one request per HTTPS connection")
                body = self._read_body(local, request.leftover, length)
                if self._run_over():
                    raise Refusal("budget", "time budget reached before HTTPS request")
                self._forward(remote, local, origin, request, body)
            except _Idle:
                self._cut("HTTPS closed before sending a request")
            except Refusal as refusal:
                if refusal.code == "budget":
                    self._cut(refusal.detail)
                self._refuse(local, refusal)
            except OSError:
                self._cut("HTTPS exchange failed; response or request cut short")

    def _https_target(self, request: _Request, target: _Target) -> _Target:
        if request.method.upper() == "CONNECT" or request.header("upgrade") is not None:
            raise Refusal("protocol", "nested tunnels and protocol upgrades are not supported")
        if not request.target.startswith("/") or request.target.startswith("//"):
            raise Refusal("protocol", "HTTPS requires an origin-form HTTP/1.x request")
        if "#" in request.target or "\\" in request.target:
            raise Refusal("bad_request", "invalid HTTPS request target")
        hosts = [value.lower() for name, value in request.headers if name == "host"]
        allowed = {f"{target.host}:{target.port}"}
        if target.port == 443:
            allowed.add(target.host)
        if len(hosts) != 1 or hosts[0] not in allowed:
            raise Refusal("protocol", "HTTPS Host must match the CONNECT destination")
        self._environments(request)  # inner headers cannot widen the outer grant
        return replace(target, tunnel=False, origin=request.target)


class EgressServer:
    """Serves the connections the sandbox's relay hands over a socket pair.

    The relay (see :mod:`sarasec.core.egress_relay`) sends one end of a fresh socket pair per
    connection with ``SCM_RIGHTS``; this side runs the broker on the other end. The host listens
    on nothing. On macOS the relay does listen on the host's loopback (the sandbox needs a port),
    which is why the broker also demands the run's secret.
    """

    def __init__(self, broker: EgressBroker) -> None:
        self.broker = broker
        self._parent, self._child = socket.socketpair()
        self._sessions = threading.BoundedSemaphore(MAX_SESSIONS)
        self._lock = threading.Lock()
        self._threads: set[threading.Thread] = set()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    @property
    def child_fd(self) -> int:
        return self._child.fileno()

    def start(self) -> None:
        self._thread.start()

    def release_child_end(self) -> None:
        """Call once the sandboxed process holds its own copy of the control socket."""
        self._child.close()

    def _loop(self) -> None:
        if sys.platform == "win32":  # no descriptor passing there; the host refuses grants anyway
            return
        while True:
            try:
                message, fds, _flags, _addr = socket.recv_fds(self._parent, 16, 4)
            except OSError:
                return
            if not message and not fds:
                return
            for fd in fds:
                try:
                    self._accept(fd)
                except Exception:  # noqa: BLE001 - one bad descriptor must not end the broker
                    with contextlib.suppress(OSError):
                        os.close(fd)
                    self.broker.reject(
                        "bad_request", "a descriptor that is not a socket was passed"
                    )

    def _accept(self, fd: int) -> None:
        sock = socket.socket(fileno=fd)
        if not self._sessions.acquire(blocking=False):
            sock.close()
            self.broker.reject("busy", "too many concurrent connections")
            return
        thread = threading.Thread(target=self._session, args=(sock,), daemon=True)
        with self._lock:
            self._threads.add(thread)
        thread.start()

    def _session(self, sock: socket.socket) -> None:
        try:
            self.broker.serve(sock)
        finally:
            self._sessions.release()
            with self._lock:
                self._threads.discard(threading.current_thread())

    def close(self) -> EgressReport:
        """Stop serving, cut open connections and return the report."""
        with contextlib.suppress(OSError):
            self._parent.shutdown(socket.SHUT_RDWR)
        self._parent.close()
        self._child.close()
        self.broker.close()
        with self._lock:
            threads = [self._thread, *self._threads]
        deadline = time.monotonic() + CLOSE_GRACE_S  # one grace period for all of them
        for thread in threads:
            if thread.ident is not None:  # a server that never started has nothing to join
                thread.join(timeout=max(0.0, deadline - time.monotonic()))
        return self.broker.report()
