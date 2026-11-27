"""Resolve and connect within one monotonic TCP deadline."""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections.abc import Sequence
from concurrent.futures import Future

_DNS_SLOT = threading.Lock()
AddressInfo = tuple[
    socket.AddressFamily,
    socket.SocketKind,
    int,
    str,
    tuple[str, int] | tuple[str, int, int, int] | tuple[int, bytes],
]


class DNSLookupError(OSError):
    pass


def remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("network deadline expired")
    return seconds


def resolve_tcp(host: str, port: int, deadline: float) -> Sequence[AddressInfo]:
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if literal.version == 4:
            return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (host, port))]
        return [(socket.AF_INET6, socket.SOCK_STREAM, 0, "", (host, port, 0, 0))]

    remaining(deadline)
    # getaddrinfo cannot be cancelled on all platforms. Reserve one slot until
    # it returns, even if the caller times out. The worker owns no connection
    # or credentials, and the CLI can exit while it is still blocked.
    if not _DNS_SLOT.acquire(blocking=False):
        raise DNSLookupError("DNS lookup is still busy; retry after it finishes")
    resolved: Future[Sequence[AddressInfo]] = Future()

    def resolve() -> Sequence[AddressInfo]:
        try:
            return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        finally:
            _DNS_SLOT.release()

    def lookup() -> None:
        try:
            resolved.set_result(resolve())
        except Exception as exc:
            resolved.set_exception(exc)

    try:
        threading.Thread(target=lookup, name="sarasec-dns", daemon=True).start()
    except RuntimeError:
        _DNS_SLOT.release()
        raise DNSLookupError("could not start DNS lookup") from None
    return resolved.result(timeout=remaining(deadline))


def connect_tcp(addresses: Sequence[AddressInfo], deadline: float) -> socket.socket:
    for family, kind, protocol, _, address in addresses:
        remaining(deadline)
        try:
            sock = socket.socket(family, kind, protocol)
        except OSError:
            continue
        try:
            sock.settimeout(remaining(deadline))
            sock.connect(address)
            return sock
        except OSError:
            sock.close()
        except BaseException:
            sock.close()
            raise
    remaining(deadline)
    raise OSError("could not connect to any resolved address")
