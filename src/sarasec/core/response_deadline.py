"""Bound connected HTTP response reads, including detached sockets and chunk framing."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager


@contextmanager
def response_deadline(
    sock: socket.socket,
    deadline: float,
    expired: threading.Event,
) -> Iterator[None]:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        expired.set()
        raise TimeoutError("response deadline expired")

    def expire() -> None:
        expired.set()
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    # HTTPConnection may detach and close its reference. Keep the descriptor alive
    # until shutdown has finished, so the timer cannot act on a recycled descriptor.
    with sock.makefile("rb", buffering=0):
        timer = threading.Timer(remaining, expire)
        timer.daemon = True
        timer.start()
        try:
            yield
        finally:
            timer.cancel()
            timer.join()
