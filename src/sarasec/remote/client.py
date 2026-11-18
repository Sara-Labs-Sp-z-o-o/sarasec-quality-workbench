"""Explicit HTTPS transport for the versioned run summary artifact."""

from __future__ import annotations

import http.client
import ipaddress
import os
import re
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from sarasec.core.netgrant import ci_network_restriction
from sarasec.core.response_deadline import response_deadline
from sarasec.remote.summary import (
    MAX_SUMMARY_BYTES,
    REPOSITORY_PATTERN,
    RUN_ID_PATTERN,
    TARGET_PATTERN,
    RunSummary,
    parse_summary,
)

TIMEOUT_S = 15
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class SyncError(ValueError):
    pass


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    tls: bool

    @property
    def origin(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        scheme = "https" if self.tls else "http"
        return f"{scheme}://{host}:{self.port}"


def endpoint(url: str, *, allow_loopback_http: bool) -> Endpoint:
    error = SyncError("coordinator URL must be an HTTPS origin or explicitly allowed loopback HTTP")
    if (
        len(url) > 300
        or not url.isascii()
        or any(ord(c) <= 32 or ord(c) == 127 or c in "%?#\\" for c in url)
    ):
        raise error
    try:
        parsed = urlsplit(url)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        raise error from None
    if (
        not host
        or parsed.path not in ("", "/")
        or parsed.username is not None
        or parsed.netloc.endswith(":")
        or port == 0
    ):
        raise error
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority += f":{port}"
    if parsed.netloc.lower() != authority:
        raise error
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in host.split(".")):
            raise error from None
    if parsed.scheme == "https":
        return Endpoint(host, port or 443, True)
    if parsed.scheme == "http" and allow_loopback_http and host == "127.0.0.1":
        return Endpoint(host, port or 80, False)
    raise error


def _exchange(
    destination: Endpoint, method: str, path: str, body: bytes | None = None
) -> tuple[int, bytes]:
    if reason := ci_network_restriction():
        raise SyncError(reason)
    token = os.environ.get("SARASEC_SYNC_TOKEN", "")
    if not re.fullmatch(r"[0-9a-f]{64}", token):
        raise SyncError("set SARASEC_SYNC_TOKEN to the project credential")
    deadline = time.monotonic() + TIMEOUT_S
    conn_type = http.client.HTTPSConnection if destination.tls else http.client.HTTPConnection
    conn = conn_type(destination.host, destination.port, timeout=TIMEOUT_S)
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Connection": "close",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    response = None
    expired = threading.Event()
    try:
        conn.request(method, path, body=body, headers=headers)
        sock = conn.sock
        if sock is None:
            raise SyncError("coordinator did not open a response socket")
        with response_deadline(sock, deadline, expired):
            response = conn.getresponse()
            if method == "GET" and response.status == 200:
                if (
                    response.getheader("Content-Encoding", "identity").lower() != "identity"
                    or response.getheader("Content-Type", "").split(";", 1)[0] != "application/json"
                ):
                    raise SyncError("coordinator returned an unexpected response type")
                content = response.read(MAX_SUMMARY_BYTES + 1)
                if len(content) > MAX_SUMMARY_BYTES:
                    raise SyncError("coordinator summary exceeds the response limit")
            else:
                content = b""
        if expired.is_set():
            raise SyncError("coordinator response timed out")
        return response.status, content
    except (OSError, http.client.HTTPException, UnicodeError):
        raise SyncError("coordinator connection failed or timed out") from None
    finally:
        if response is not None:
            response.close()
        conn.close()


def push(destination: Endpoint, summary: RunSummary) -> bool:
    path = f"/v1/projects/{summary.target_id}/runs"
    status, _ = _exchange(destination, "POST", path, summary.model_dump_json().encode())
    if status not in (201, 204):
        raise SyncError(f"coordinator rejected the upload (HTTP {status})")
    return status == 201


def pull(destination: Endpoint, target_id: str, repository: str, run_id: str) -> RunSummary:
    if not (
        re.fullmatch(TARGET_PATTERN, target_id)
        and re.fullmatch(REPOSITORY_PATTERN, repository)
        and re.fullmatch(RUN_ID_PATTERN, run_id)
    ):
        raise SyncError("invalid target, repository or run ID")
    status, content = _exchange(destination, "GET", f"/v1/projects/{target_id}/runs/{run_id}")
    if status != 200:
        raise SyncError(f"coordinator could not return the summary (HTTP {status})")
    summary = parse_summary(content)
    if (summary.target_id, summary.repository, summary.run_id) != (target_id, repository, run_id):
        raise SyncError("coordinator returned a different project or run")
    return summary
