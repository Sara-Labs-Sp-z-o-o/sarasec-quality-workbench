"""Relay bounded HTTP requests over inherited pipes, with TLS verified by the host.

Each frame holds one HTTP/1.x message, including its body, preceded by an unsigned
32-bit big-endian byte count. A malformed frame terminates the pipe exchange.
"""

from __future__ import annotations

import ssl
import threading
from typing import IO

from sarasec.core.egress import CLOSE_GRACE_S, MAX_PIPE_REQUEST_BYTES, EgressBroker, EgressReport
from sarasec.core.netgrant import NetworkGrant
from sarasec.core.winjob import BrokerPipes

_LENGTH_BYTES = 4


def _read(stream: IO[bytes], size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


def _write(stream: IO[bytes], data: bytes) -> None:
    offset = 0
    while offset < len(data):
        written = stream.write(data[offset:])
        if not written:
            raise OSError("broker pipe write made no progress")
        offset += written


def relay_pipe_request(
    pipes: BrokerPipes, broker: EgressBroker, upstream_tls: ssl.SSLContext
) -> bool:
    """Relay one frame. Return false when the pipe is done or its framing is broken."""
    try:
        header = _read(pipes.requests, _LENGTH_BYTES)
        if not header:
            return False
        length = int.from_bytes(header, "big")
        if len(header) != _LENGTH_BYTES or not 0 < length <= MAX_PIPE_REQUEST_BYTES:
            broker.reject("protocol", "invalid broker pipe frame length")
            return False
        request = _read(pipes.requests, length)
        if len(request) != length:
            broker.reject("protocol", "broker pipe request ended inside a frame")
            return False
    except (OSError, ValueError):
        broker.reject("protocol", "broker pipe request could not be read")
        return False
    response = broker.exchange_pipe(request, upstream_tls)
    try:
        _write(pipes.responses, len(response).to_bytes(_LENGTH_BYTES, "big"))
        _write(pipes.responses, response)
        pipes.responses.flush()
    except (OSError, ValueError):
        broker.lose_pipe_response()
        return False
    return True


class PipeEgressServer:
    """One executor run's broker. Close the child job before stopping its relay."""

    def __init__(self, grant: NetworkGrant) -> None:
        self._broker = EgressBroker(grant)
        self._tls = ssl.create_default_context()
        self._thread: threading.Thread | None = None
        self._report: EgressReport | None = None

    def start(self, pipes: BrokerPipes) -> None:
        def serve() -> None:
            # Closing the response end signals EOF on invalid framing or transport failure.
            with pipes.requests, pipes.responses:
                while relay_pipe_request(pipes, self._broker, self._tls):
                    pass

        self._thread = threading.Thread(target=serve, daemon=True)
        try:
            self._thread.start()
        except RuntimeError as exc:
            raise OSError(f"cannot start the Windows egress broker: {exc}") from exc

    def revoke(self) -> None:
        """Stop upstream traffic immediately, before waiting for the relay thread."""
        self._broker.close()

    def close(self) -> EgressReport:
        if self._report is None:
            self.revoke()
            if self._thread is not None and self._thread.ident is not None:
                self._thread.join(timeout=CLOSE_GRACE_S)
            self._report = self._broker.report()
        return self._report
