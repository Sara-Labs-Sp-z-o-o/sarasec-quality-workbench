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
* the request count, the run time, the concurrency and the bytes moved are budgeted, request
  heads and bodies are bounded, redirects are never followed (a redirect target is just another
  connection that has to pass these checks) and nothing is sent upstream before the checks passed.

A refusal answers with a status line that starts with the reason code (``403 not_listed: ...``)
and ``X-Sarasec-Egress: refused``. The plugin cannot talk its way past the broker: it has no other
route out (see :func:`sarasec.core.executor.run_command`).
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
import select
import socket
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from sarasec.core.netgrant import NetworkGrant

PROXY_VARIABLE = "SARASEC_EGRESS_PROXY"
LOCAL_PORT_VARIABLE = "SARASEC_EGRESS_LOCAL_PORT"
ENVIRONMENT_HEADER = "x-sarasec-environment"
ENVIRONMENTS = ("isolated_test", "staging")
MAX_HEAD_BYTES = 16 * 1024
MAX_UPLOAD_BYTES = 1024 * 1024
MAX_DOWNLOAD_BYTES = 16 * 1024 * 1024
HEAD_TIMEOUT_S = 10.0
CONNECT_TIMEOUT_S = 10.0
IDLE_TIMEOUT_S = 30.0
MAX_SESSIONS = 64
MAX_NOTES = 5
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


class Refusal(Exception):
    """A request the grant does not allow. ``code`` is the stable reason the plugin sees."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class UpstreamError(Exception):
    """The destination was allowed but could not be reached."""


@dataclass(frozen=True)
class EgressReport:
    """What the broker did for one run."""

    requests: int  # connections admitted: each plain request and each tunnel
    refused: int
    bytes_up: int
    bytes_down: int
    notes: tuple[str, ...]
    stopped: str | None

    def violation(self) -> str | None:
        """Why the run counts as having tried to leave the grant, or None."""
        if not self.refused:
            return None
        first = f"; first: {self.notes[0]}" if self.notes else ""
        return f"{self.refused} connection(s) outside the network grant were refused{first}"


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


def refusal_in(address: str, environments: Iterable[str]) -> str | None:
    """None when the address fits at least one of the environments, else why not."""
    reasons: list[str] = []
    for environment in environments:
        why = address_refusal(address, environment)
        if why is None:
            return None
        reasons.append(why)
    return reasons[0] if reasons else "fits no allowed environment"


def is_listed(host: str, port: int, hosts: Iterable[str]) -> bool:
    """Whether the grant names this host and port. An entry without a port means 80 and 443."""
    for entry in hosts:
        name, sep, wanted = entry.lower().partition(":")
        if name != host:
            continue
        if not sep:
            if port in _DEFAULT_PORTS:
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


def _read_request(client: socket.socket) -> _Request:
    buffer = b""
    deadline = time.monotonic() + HEAD_TIMEOUT_S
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
            raise Refusal("bad_request", "connection closed before a request")
        buffer += data
    head, _, leftover = buffer.partition(b"\r\n\r\n")
    if len(head) > MAX_HEAD_BYTES:
        raise Refusal("bad_request", f"request head exceeds {MAX_HEAD_BYTES} bytes")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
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


def _parse_target(request: _Request) -> _Target:
    if request.method == "CONNECT":
        match = _AUTHORITY.fullmatch(request.target)
        if match is None or not 0 < int(match.group(2)) < 65536:
            raise Refusal("bad_request", "CONNECT needs a host:port target")
        return _Target(match.group(1).lower(), int(match.group(2)), True, "")
    if not request.target.lower().startswith("http://"):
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
    return _Target(host.lower(), 80 if port is None else port, False, origin)


def _forward_head(request: _Request, target: _Target, length: int) -> bytes:
    authority = target.host if target.port == 80 else f"{target.host}:{target.port}"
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
        clock: Callable[[], float] = time.monotonic,
        resolver: Callable[[str, int], list[str]] = resolve,
    ) -> None:
        self.grant = grant
        self._clock = clock
        self._resolver = resolver
        self._lock = threading.Lock()
        self._gate = threading.BoundedSemaphore(grant.max_concurrency)
        self._deadline = clock() + grant.max_duration_seconds
        self._admitted = 0
        self._refused = 0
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
            )

    def close(self) -> None:
        """Cut every connection that is still open."""
        with self._lock:
            self._closed = True
            sockets = list(self._open)
        for sock in sockets:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            sock.close()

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
        self._track(client)
        try:
            try:
                self._serve(client)
            except Refusal as refusal:
                self._refuse(client, refusal)
            except UpstreamError as exc:
                self._reply(client, 502, f"upstream: {exc}", marker="unreachable")
        except OSError:
            pass
        finally:
            self._untrack(client)
            client.close()

    def _refuse(self, client: socket.socket, refusal: Refusal) -> None:
        with self._lock:
            self._refused += 1
        self._note(f"{refusal.code}: {refusal.detail}")
        status = {"busy": 503, "bad_request": 400}.get(refusal.code, 403)
        self._reply(client, status, f"{refusal.code}: {refusal.detail}", marker="refused")

    def _reply(
        self, client: socket.socket, status: int, reason: str, *, marker: str | None = None
    ) -> None:
        phrase = _printable(reason, 200)
        body = (phrase + "\n").encode("ascii")
        head = f"HTTP/1.1 {status} {phrase}\r\n"
        if marker:
            head += f"X-Sarasec-Egress: {marker}\r\n"
        head += (
            f"Content-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        )
        client.settimeout(HEAD_TIMEOUT_S)
        client.sendall(head.encode("ascii") + body)

    def _serve(self, client: socket.socket) -> None:
        request = _read_request(client)
        target = _parse_target(request)
        environments = self._environments(request)
        if not is_listed(target.host, target.port, self.grant.hosts):
            raise Refusal("not_listed", f"{target.host}:{target.port} is not in allowed_hosts")
        length = 0 if target.tunnel else _body_length(request)
        self._admit()
        if not self._gate.acquire(timeout=HEAD_TIMEOUT_S):
            raise Refusal("busy", "too many concurrent connections")
        try:
            upstream = self._connect(target, environments)
            self._track_upstream(upstream)
            try:
                if target.tunnel:
                    self._tunnel(client, upstream)
                else:
                    body = self._read_body(client, request.leftover, length)
                    upstream.sendall(_forward_head(request, target, length) + body)
                    self._count(len(body), 0)
                    self._relay_response(upstream, client)
            finally:
                self._untrack(upstream)
                upstream.close()
        finally:
            self._gate.release()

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
            try:
                return socket.create_connection((address, target.port), CONNECT_TIMEOUT_S)
            except OSError:
                continue
        raise UpstreamError("cannot connect to any address of the target")

    def _read_body(self, client: socket.socket, leftover: bytes, length: int) -> bytes:
        body = leftover[:length]
        while len(body) < length:
            client.settimeout(HEAD_TIMEOUT_S)
            try:
                data = client.recv(min(_CHUNK, length - len(body)))
            except OSError as exc:
                raise Refusal("bad_request", "request body not received") from exc
            if not data:
                raise Refusal("bad_request", "request body ended early")
            body += data
        return body

    def _relay_response(self, upstream: socket.socket, client: socket.socket) -> None:
        total = 0
        while not self._run_over():
            ready, _, _ = select.select([upstream], [], [], IDLE_TIMEOUT_S)
            if not ready:
                self._note("upstream went silent; connection closed")
                return
            data = upstream.recv(_CHUNK)
            if not data:
                return
            total += len(data)
            if total > MAX_DOWNLOAD_BYTES:
                self._note(f"response over {MAX_DOWNLOAD_BYTES} bytes; connection closed")
                return
            self._count(0, len(data))
            client.settimeout(HEAD_TIMEOUT_S)
            client.sendall(data)
        self._note("time budget reached during a response; connection closed")

    def _tunnel(self, client: socket.socket, upstream: socket.socket) -> None:
        client.settimeout(HEAD_TIMEOUT_S)
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        sent = {client: 0, upstream: 0}
        other = {client: upstream, upstream: client}
        idle_since = time.monotonic()
        while not self._run_over():
            ready, _, _ = select.select([client, upstream], [], [], 1.0)
            if not ready:
                if time.monotonic() - idle_since > IDLE_TIMEOUT_S:
                    return
                continue
            for sock in ready:
                data = sock.recv(_CHUNK)
                if not data:
                    return
                idle_since = time.monotonic()
                limit = MAX_UPLOAD_BYTES if sock is client else MAX_DOWNLOAD_BYTES
                sent[sock] += len(data)
                if sent[sock] > limit:
                    self._note(f"tunnel over {limit} bytes; connection closed")
                    return
                self._count(len(data) if sock is client else 0, 0 if sock is client else len(data))
                other[sock].settimeout(HEAD_TIMEOUT_S)
                other[sock].sendall(data)
        self._note("time budget reached inside a tunnel; connection closed")


class EgressServer:
    """Serves the connections the sandbox's relay hands over a socket pair.

    The relay (see :mod:`sarasec.core.egress_relay`) sends one end of a fresh socket pair per
    connection with ``SCM_RIGHTS``; this side runs the broker on the other end. Nothing listens
    on the host, so nothing but the sandboxed run can reach the broker.
    """

    def __init__(self, broker: EgressBroker) -> None:
        self.broker = broker
        self._parent, self._child = socket.socketpair()
        self._sessions = threading.BoundedSemaphore(MAX_SESSIONS)
        self._threads: list[threading.Thread] = []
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
        while True:
            try:
                message, fds, _flags, _addr = socket.recv_fds(self._parent, 16, 4)
            except OSError:
                return
            if not message and not fds:
                return
            for fd in fds:
                sock = socket.socket(fileno=fd)
                if not self._sessions.acquire(blocking=False):
                    sock.close()
                    continue
                thread = threading.Thread(target=self._session, args=(sock,), daemon=True)
                self._threads.append(thread)
                thread.start()

    def _session(self, sock: socket.socket) -> None:
        try:
            self.broker.serve(sock)
        finally:
            self._sessions.release()

    def close(self) -> EgressReport:
        """Stop serving, cut open connections and return the report."""
        with contextlib.suppress(OSError):
            self._parent.shutdown(socket.SHUT_RDWR)
        self._parent.close()
        self._child.close()
        self.broker.close()
        self._thread.join(timeout=2.0)
        for thread in list(self._threads):
            thread.join(timeout=2.0)
        return self.broker.report()
