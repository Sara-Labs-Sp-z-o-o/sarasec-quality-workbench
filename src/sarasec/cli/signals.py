"""Explicit, read-only acquisition of sanitized runtime metadata; never runs during a scan."""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import ssl
import threading
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any
from urllib.parse import urlencode
from uuid import UUID

import typer

from sarasec.core.netgrant import ci_network_restriction
from sarasec.core.response_deadline import response_deadline
from sarasec.remote.client import SyncError, endpoint

signals_app = typer.Typer(help="Fetch sanitized advisory runtime snapshots.", no_args_is_help=True)
MAX_BYTES = 1024 * 1024
TIMEOUT = 20.0
HOSTS = {"us": "us.posthog.com", "eu": "eu.posthog.com"}
ISSUE_STATUSES = {"active", "resolved", "suppressed", "archived", "pending_release"}


class Region(StrEnum):
    US = "us"
    EU = "eu"


class FetchError(Exception):
    """Safe, fixed diagnostics only: upstream bodies and credentials are never echoed."""


def _uuid(value: object) -> str:
    if not isinstance(value, str):
        raise FetchError("PostHog returned an invalid finding or run ID")
    try:
        return str(UUID(value))
    except ValueError:
        raise FetchError("PostHog returned an invalid finding or run ID") from None


def _date(value: object) -> datetime:
    if not isinstance(value, str) or len(value) > 40:
        raise FetchError("PostHog returned an invalid emission timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError
        return parsed.astimezone(UTC)
    except (ValueError, OverflowError):
        raise FetchError("PostHog returned an invalid emission timestamp") from None


def _get(host: str, path: str, token: str) -> bytes:
    """One HTTPS GET, no proxy environment, redirects, retries or response-body diagnostics."""
    deadline = time.monotonic() + TIMEOUT
    conn = http.client.HTTPSConnection(host, timeout=TIMEOUT, context=ssl.create_default_context())
    response: http.client.HTTPResponse | None = None
    expired = threading.Event()
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "Accept-Encoding": "identity",
            },
        )
        # Retain the actual socket before HTTPConnection can detach it for a closing
        # response. Its public methods remain usable while response I/O references exist.
        sock = conn.sock
        if sock is None:
            raise FetchError("PostHog connection has no response socket")
        with response_deadline(sock, deadline, expired):
            response = conn.getresponse()
            if response.status != 200:
                raise FetchError(f"PostHog returned HTTP {response.status}; no snapshot emitted")
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise FetchError("PostHog returned an unsupported content encoding")
            length = response.getheader("Content-Length")
            if length is not None and (
                not length.isascii() or not length.isdecimal() or len(length) > 8
            ):
                raise FetchError("PostHog returned an invalid content length")
            expected = int(length) if length is not None else None
            if expected is not None and expected > MAX_BYTES:
                raise FetchError("PostHog response exceeds 1 MiB")
            data = bytearray()
            while not response.isclosed():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise FetchError("PostHog fetch exceeded its time limit")
                sock.settimeout(remaining)
                chunk = response.read1(min(65536, MAX_BYTES + 1 - len(data)))
                if expired.is_set() or time.monotonic() >= deadline:
                    raise FetchError("PostHog fetch exceeded its time limit")
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > MAX_BYTES:
                    raise FetchError("PostHog response exceeds 1 MiB")
            if expected is not None and expected != len(data):
                raise FetchError("PostHog response was truncated; no snapshot emitted")
            return bytes(data)
    except (OSError, http.client.HTTPException):
        if expired.is_set():
            raise FetchError("PostHog fetch exceeded its time limit") from None
        raise FetchError("PostHog HTTPS request failed; no snapshot emitted") from None
    finally:
        if response is not None:
            response.close()
        conn.close()


def _request_preview(host: str, path: str, key_env: str, scope: str) -> dict[str, str | int | None]:
    return {
        "kind": "posthog_request_preview",
        "method": "GET",
        "url": f"https://{host}{path}",
        "credential_env": key_env,
        "required_scope": scope,
        "max_response_bytes": MAX_BYTES,
        "fetch_blocked_reason": ci_network_restriction(),
    }


def fetch_posthog(
    project_id: int,
    region: Region,
    lookback_hours: int,
    max_signals: int,
    *,
    preview: bool = False,
) -> dict[str, Any]:
    """Preview or fetch one bounded recent-emissions window with sanitized metadata."""
    if not preview and (restriction := ci_network_restriction()):
        raise FetchError(f"credentialed PostHog fetch is disabled: {restriction}")
    if not (1 <= project_id <= 2**31 and 1 <= lookback_hours <= 168 and 1 <= max_signals <= 200):
        raise FetchError("invalid PostHog project, lookback or signal limit")
    end = datetime.now(UTC)
    start = end - timedelta(hours=lookback_hours)
    query = urlencode(
        {"date_from": start.isoformat(), "date_to": end.isoformat(), "limit": max_signals}
    )
    path = f"/api/projects/{project_id}/signals/scout/runs/emissions/recent/?{query}"
    host, key_env, scope = HOSTS[region], "SARASEC_POSTHOG_API_KEY", "signal_scout:read"
    if preview:
        return _request_preview(host, path, key_env, scope)
    token = os.environ.get(key_env, "")
    if re.fullmatch(r"[A-Za-z0-9_-]{16,512}", token) is None:
        raise FetchError(f"set {key_env} to a project-restricted {scope} key")
    raw = _get(host, path, token)
    if len(raw) > MAX_BYTES:
        raise FetchError("PostHog response exceeds 1 MiB")
    try:
        rows = json.loads(raw)
    except (ValueError, RecursionError):
        raise FetchError("PostHog response is not valid JSON") from None
    if not isinstance(rows, list) or len(rows) > max_signals:
        raise FetchError("PostHog response must be a bounded list of emissions")
    signals = []
    seen: set[str] = set()
    for row in rows:
        if (
            not isinstance(row, dict)
            or "severity" not in row
            or row["severity"] not in (None, "P0", "P1", "P2", "P3", "P4")
        ):
            raise FetchError("PostHog returned an invalid emission severity")
        ident, run = _uuid(row.get("id")), _uuid(row.get("run_id"))
        emitted = _date(row.get("emitted_at"))
        if ident in seen or not start <= emitted < end:
            raise FetchError("PostHog returned duplicate or out-of-window emissions")
        seen.add(ident)
        signals.append(
            {
                "id": ident,
                "run_id": run,
                "severity": row["severity"],
                "emitted_at": emitted.isoformat(),
            }
        )
    return {
        "schema_version": 1,
        "project_id": project_id,
        "region": region.value,
        "fetched_at": datetime.now(UTC).isoformat(),
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "limit": max_signals,
        "capped": len(rows) == max_signals,
        "signals": signals,
    }


def fetch_posthog_errors(
    project_id: int,
    region: Region | None,
    max_issues: int,
    *,
    self_hosted_origin: str | None = None,
    preview: bool = False,
) -> dict[str, Any]:
    """Preview or fetch the first bounded page of sanitized PostHog issues."""
    if not preview and (restriction := ci_network_restriction()):
        raise FetchError(f"credentialed PostHog fetch is disabled: {restriction}")
    if not (1 <= project_id <= 2**31 and 1 <= max_issues <= 200):
        raise FetchError("invalid PostHog project or issue limit")
    if (region is None) == (self_hosted_origin is None):
        raise FetchError("select one PostHog destination with --region or --self-hosted-origin")
    origin = None
    if self_hosted_origin is not None:
        try:
            destination = endpoint(self_hosted_origin, allow_loopback_http=False)
        except SyncError:
            raise FetchError("self-hosted PostHog requires an HTTPS origin") from None
        try:
            destination = replace(destination, host=str(ipaddress.ip_address(destination.host)))
        except ValueError:
            pass  # endpoint already validated an ordinary DNS hostname
        origin = destination.origin
        host = origin.removeprefix("https://")
        key_env = "SARASEC_POSTHOG_SELF_HOSTED_ERROR_KEY"
    else:
        assert region is not None
        host = HOSTS[region]
        key_env = "SARASEC_POSTHOG_ERROR_KEY"
    query = urlencode({"limit": max_issues, "offset": 0})
    path = f"/api/projects/{project_id}/error_tracking/issues/?{query}"
    scope = "error_tracking:read"
    if preview:
        return _request_preview(host, path, key_env, scope)
    token = os.environ.get(key_env, "")
    if re.fullmatch(r"[A-Za-z0-9_-]{16,512}", token) is None:
        raise FetchError(f"set {key_env} to a project-restricted {scope} key")
    raw = _get(host, path, token)
    if len(raw) > MAX_BYTES:
        raise FetchError("PostHog response exceeds 1 MiB")
    try:
        page = json.loads(raw)
    except (ValueError, RecursionError):
        raise FetchError("PostHog response is not valid JSON") from None
    if not isinstance(page, dict) or "next" not in page:
        raise FetchError("PostHog response must be a bounded issue page")
    rows, next_page = page.get("results"), page["next"]
    if (
        not isinstance(rows, list)
        or len(rows) > max_issues
        or (next_page is not None and (not isinstance(next_page, str) or not next_page))
    ):
        raise FetchError("PostHog response must be a bounded issue page")
    now = datetime.now(UTC)
    issues = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(status := row.get("status"), str):
            raise FetchError("PostHog returned an invalid error tracking issue")
        ident = _uuid(row.get("id"))
        first_seen = _date(value) if (value := row.get("first_seen")) is not None else None
        if ident in seen or (first_seen is not None and first_seen > now):
            raise FetchError("PostHog returned a duplicate or future-dated issue")
        seen.add(ident)
        issues.append(
            {
                "id": ident,
                "status": status if status in ISSUE_STATUSES else "unknown",
                "first_seen": first_seen.isoformat() if first_seen else None,
            }
        )
    return {
        "schema_version": 1,
        "kind": "error_tracking",
        "project_id": project_id,
        "region": region.value if region is not None else "self_hosted",
        "fetched_at": now.isoformat(),
        "limit": max_issues,
        "capped": next_page is not None,
        "issues": issues,
        **({"origin": origin} if origin is not None else {}),
    }


@signals_app.command("posthog")
def posthog(
    project_id: Annotated[int, typer.Option(min=1, max=2**31, help="Selected PostHog project ID.")],
    region: Annotated[Region, typer.Option(help="PostHog Cloud region; no custom hosts.")],
    lookback_hours: Annotated[int, typer.Option(min=1, max=168)] = 24,
    max_signals: Annotated[int, typer.Option(min=1, max=200)] = 100,
    preview: Annotated[
        bool, typer.Option("--preview", help="Show the GET request and required scope offline.")
    ] = False,
) -> None:
    """Print a sanitized snapshot. Reads SARASEC_POSTHOG_API_KEY; requires signal_scout:read.

    Makes one read-only HTTPS request. Never reads source or writes files. Redirect stdout
    to an artifact for offline signals.posthog ingestion. No PR-job fetches or write scopes.
    In CI, a confirmed non-PR GitHub Actions event is required; unknown contexts are refused.
    """
    try:
        result = fetch_posthog(project_id, region, lookback_hours, max_signals, preview=preview)
    except FetchError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(3) from None
    typer.echo(json.dumps(result, indent=2, sort_keys=True))


@signals_app.command("posthog-errors")
def posthog_errors(
    project_id: Annotated[int, typer.Option(min=1, max=2**31, help="Selected PostHog project ID.")],
    region: Annotated[Region | None, typer.Option(help="PostHog Cloud region.")] = None,
    self_hosted_origin: Annotated[
        str | None, typer.Option(help="HTTPS origin of a self-hosted PostHog instance.")
    ] = None,
    max_issues: Annotated[int, typer.Option(min=1, max=200)] = 100,
    preview: Annotated[
        bool, typer.Option("--preview", help="Show the GET request and required scope offline.")
    ] = False,
) -> None:
    """Print one sanitized page of issues using a project-restricted error_tracking:read key."""
    try:
        result = fetch_posthog_errors(
            project_id, region, max_issues, self_hosted_origin=self_hosted_origin, preview=preview
        )
    except FetchError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(3) from None
    typer.echo(json.dumps(result, indent=2, sort_keys=True))
