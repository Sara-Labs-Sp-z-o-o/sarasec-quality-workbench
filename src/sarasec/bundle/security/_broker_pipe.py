"""Client for the Windows host's inherited, length-prefixed HTTP broker pipes."""

from __future__ import annotations

import http.client
import io
import os
import socket
import sys
import threading
from collections.abc import Mapping
from contextlib import ExitStack, suppress
from typing import IO, cast

_READ_HANDLE = "SARASEC_BROKER_READ_HANDLE"
_WRITE_HANDLE = "SARASEC_BROKER_WRITE_HANDLE"
_MAX_REQUEST = 16 * 1024 + 4 + 1024 * 1024
_MAX_RESPONSE = 16 * 1024 * 1024
_OPEN_LOCK = threading.Lock()
_client: PipeClient | str | None = None


class _HttpBuffer(io.BytesIO):
    """The in-memory I/O used by http.client to encode or decode one message."""

    def sendall(self, data: bytes) -> None:
        self.write(data)

    def makefile(self, mode: str) -> io.BytesIO:
        return self


class PipeClient:
    def __init__(self, responses: IO[bytes], requests: IO[bytes]) -> None:
        self._responses = responses
        self._requests = requests
        self._lock = threading.Lock()
        self._broken = False

    def exchange(
        self, method: str, target: str, headers: Mapping[str, str], body: bytes = b""
    ) -> http.client.HTTPResponse:
        # Use http.client's request validation and encoding with no socket to open.
        with _HttpBuffer() as encoded:
            connection = http.client.HTTPConnection("localhost")
            connection.auto_open = False
            connection.sock = cast(socket.socket, encoded)
            connection.request(method, target, body=body or None, headers=dict(headers))
            request = encoded.getvalue()
        if len(request) > _MAX_REQUEST:
            raise OSError("broker request exceeds the pipe frame limit")

        with self._lock:
            if self._broken:
                raise OSError("broker pipe is closed")
            try:
                frame = len(request).to_bytes(4, "big") + request
                if self._requests.write(frame) != len(frame):
                    raise OSError("could not write the full broker request")
                self._requests.flush()
                header = self._responses.read(4)
                size = int.from_bytes(header, "big")
                if len(header) != 4 or not 0 < size <= _MAX_RESPONSE:
                    raise OSError("invalid broker response frame size")
                data = self._responses.read(size)
                if len(data) != size:
                    raise OSError("broker response ended inside a frame")
            except (OSError, ValueError) as exc:
                self._broken = True
                for stream in (self._requests, self._responses):
                    with suppress(OSError):
                        stream.close()
                raise OSError("Windows broker pipe exchange failed") from exc
        response = http.client.HTTPResponse(cast(socket.socket, _HttpBuffer(data)), method=method)
        response.begin()
        return response


def _open_pipes(read: str, write: str) -> PipeClient:
    if sys.platform != "win32":
        raise OSError("broker handles require Windows")
    import _winapi
    import msvcrt

    read_handle, write_handle = int(read), int(write)
    if min(read_handle, write_handle) <= 0 or read_handle == write_handle:
        raise ValueError("invalid broker handles")
    unclaimed = {read_handle, write_handle}

    def close_unclaimed() -> None:
        for handle in unclaimed:
            with suppress(OSError, OverflowError):
                _winapi.CloseHandle(handle)

    def stream(handle: int, flags: int, mode: str) -> IO[bytes]:
        fd = msvcrt.open_osfhandle(handle, flags | os.O_BINARY | os.O_NOINHERIT)
        unclaimed.remove(handle)  # The CRT now owns the handle.
        try:
            return os.fdopen(fd, mode)
        except BaseException:
            os.close(fd)
            raise

    with ExitStack() as cleanup:
        cleanup.callback(close_unclaimed)
        for handle in (read_handle, write_handle):
            os.set_handle_inheritable(handle, False)
        responses = cleanup.enter_context(stream(read_handle, os.O_RDONLY, "rb"))
        requests = cleanup.enter_context(stream(write_handle, os.O_WRONLY, "wb"))
        cleanup.pop_all()
        return PipeClient(responses, requests)


def inherited_client() -> PipeClient | None:
    """Adopt the host handles once, and serialize all requests within this process."""
    global _client
    if sys.platform != "win32":
        return None
    with _OPEN_LOCK:
        if _client is None:
            read, write = os.environ.get(_READ_HANDLE), os.environ.get(_WRITE_HANDLE)
            if read is None and write is None:
                return None
            try:
                _client = _open_pipes(read or "", write or "")
            except (OSError, ValueError, OverflowError):
                _client = "could not open the inherited Windows broker pipes"
        if isinstance(_client, str):
            raise OSError(_client)
        return _client
