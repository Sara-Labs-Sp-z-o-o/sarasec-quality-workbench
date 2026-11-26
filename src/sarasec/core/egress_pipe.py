"""Relay bounded HTTP requests over inherited pipes, with TLS verified by the host.

Each frame holds one HTTP/1.x message, including its body, preceded by an unsigned
32-bit big-endian byte count. A malformed frame terminates the pipe exchange.
"""

from __future__ import annotations

import ssl
from typing import IO

from sarasec.core.egress import MAX_PIPE_REQUEST_BYTES, EgressBroker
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
