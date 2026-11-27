"""Bound a credential-safe JSON exchange for an explicitly selected advice provider."""

from __future__ import annotations

import http.client
import json
import threading
import time
from typing import Any

from sarasec.advisory import contract
from sarasec.advisory.contract import AdviceError
from sarasec.core.response_deadline import response_deadline

MAX_BYTES = 1024 * 1024


def parse_json(data: str | bytearray) -> Any:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("duplicate JSON field")
        return value

    return json.loads(data, object_pairs_hook=unique_object)


def exchange_json(
    conn: http.client.HTTPConnection,
    method: str,
    path: str,
    body: dict[str, Any] | None,
    deadline: float,
    *,
    label: str,
    token: str | None = None,
) -> dict[str, Any]:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AdviceError(f"{label} request sequence exceeded its time budget")
    payload = contract.canonical(body).encode() if body is not None else None
    if payload is not None and len(payload) > 16 * 1024:
        raise AdviceError(f"{label} request exceeds 16 KiB")
    response: http.client.HTTPResponse | None = None
    expired = threading.Event()
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Accept-Encoding": "identity",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    try:
        conn.connect()
        sock = conn.sock
        if sock is None:
            raise AdviceError(f"{label} connection has no response socket")
        with response_deadline(sock, deadline, expired):
            sock.settimeout(max(deadline - time.monotonic(), 0.001))
            conn.request(method, path, body=payload, headers=headers)
            response = conn.getresponse()
            if response.status != 200:
                raise AdviceError(f"{label} returned HTTP {response.status}; no receipt emitted")
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise AdviceError(f"{label} returned an unsupported content encoding")
            length = response.getheader("Content-Length")
            if length is not None and (
                len(length) > 8 or not length.isascii() or not length.isdecimal()
            ):
                raise AdviceError(f"invalid {label} content length")
            expected = int(length) if length is not None else None
            if expected is not None and expected > MAX_BYTES:
                raise AdviceError(f"{label} response exceeds 1 MiB")
            data = bytearray()
            while not response.isclosed():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AdviceError(f"{label} request sequence exceeded its time budget")
                sock.settimeout(remaining)
                chunk = response.read1(min(65536, MAX_BYTES + 1 - len(data)))
                if expired.is_set() or time.monotonic() >= deadline:
                    raise AdviceError(f"{label} request sequence exceeded its time budget")
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > MAX_BYTES:
                    raise AdviceError(f"{label} response exceeds 1 MiB")
            if expected is not None and len(data) != expected:
                raise AdviceError(f"{label} response was truncated")
        value = parse_json(data)
        if not isinstance(value, dict):
            raise AdviceError(f"{label} response must be a JSON object")
        return value
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        raise AdviceError(f"{label} request failed; no receipt emitted") from None
    finally:
        if response is not None:
            response.close()
        conn.close()
