"""Offline, advisory-only ingestion of minimal PostHog snapshots."""

from __future__ import annotations

import ipaddress
import json
import re
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import _bundle
import _net
from _bundle import CheckError, Result

HOSTS = {"us": "us.posthog.com", "eu": "eu.posthog.com"}
SEVERITIES = {"P0": "critical", "P1": "high", "P2": "medium", "P3": "low", "P4": "info"}
COMMON_FIELDS = {
    "schema_version",
    "project_id",
    "region",
    "fetched_at",
    "limit",
    "capped",
}
SCOUT_FIELDS = COMMON_FIELDS | {"window_start", "window_end", "signals"}
ISSUE_FIELDS = COMMON_FIELDS | {"kind", "issues"}
SIGNAL_FIELDS = {"id", "run_id", "severity", "emitted_at"}
ISSUE_STATUSES = {"active", "resolved", "suppressed", "archived", "pending_release", "unknown"}


def _date(value: object) -> datetime:
    try:
        if not isinstance(value, str) or len(value) > 40:
            raise ValueError
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError
        return parsed.astimezone(UTC)
    except (ValueError, OverflowError):
        raise CheckError("PostHog snapshot contains an invalid timestamp") from None


def _uuid(value: object) -> str:
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError
        return value
    except ValueError:
        raise CheckError("PostHog snapshot contains an invalid ID") from None


def _unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise CheckError("PostHog snapshot contains duplicate JSON fields")
    return fields


def parse_snapshot(
    artifact: _bundle.Artifact,
    project_id: int,
    region: str,
    max_age_hours: int,
    *,
    now: datetime | None = None,
    origin: str = "",
) -> tuple[list[dict[str, Any]], bool]:
    """Strictly validate every field before projecting only safe metadata into findings."""
    issue_origin = _configured_origin(region, origin)
    findings, capped, _ = _parse_snapshot(
        artifact, project_id, region, max_age_hours, now, issue_origin
    )
    return findings, capped


def _self_hosted_origin(origin: str) -> str:
    try:
        if (
            len(origin) > 300
            or not origin.isascii()
            or any(ord(char) <= 32 or ord(char) == 127 or char in "%?#\\" for char in origin)
        ):
            raise ValueError
        parsed = _net.parse_endpoint(origin)
        parts = urlsplit(origin)
        if parsed.scheme != "https" or parts.path not in ("", "/"):
            raise ValueError
        if parts.netloc.lower() not in (parsed.authority, parsed.hostport):
            raise ValueError
        try:
            parsed = replace(parsed, host=str(ipaddress.ip_address(parsed.host)))
        except ValueError:
            if len(parsed.host) > 253 or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in parsed.host.split(".")
            ):
                raise ValueError from None
        return f"https://{parsed.hostport}"
    except (ValueError, _net.Refused):
        raise CheckError("Self-hosted PostHog requires a valid configured HTTPS origin") from None


def _configured_origin(region: str, origin: str) -> str:
    if region == "self_hosted":
        return _self_hosted_origin(origin)
    if origin:
        raise CheckError("The PostHog origin setting requires region self_hosted")
    return f"https://{HOSTS[region]}"


def _parse_snapshot(
    artifact: _bundle.Artifact,
    project_id: int,
    region: str,
    max_age_hours: int,
    now: datetime | None,
    issue_origin: str,
) -> tuple[list[dict[str, Any]], bool, bool]:
    try:
        data = json.loads(artifact.data.decode("utf-8"), object_pairs_hook=_unique_members)
    except (ValueError, RecursionError):
        raise CheckError("PostHog snapshot is not valid UTF-8 JSON") from None
    if not isinstance(data, dict):
        raise CheckError("not a minimal SaraSec PostHog snapshot (unexpected or missing fields)")
    issue_page = data.get("kind") == "error_tracking"
    self_hosted = region == "self_hosted"
    if self_hosted and not issue_page:
        raise CheckError("Self-hosted PostHog requires an error tracking snapshot")
    fields = ISSUE_FIELDS if issue_page else SCOUT_FIELDS
    if self_hosted:
        fields = fields | {"origin"}
    if set(data) != fields:
        raise CheckError("not a minimal SaraSec PostHog snapshot (unexpected or missing fields)")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise CheckError("unsupported PostHog snapshot version")
    if type(data["project_id"]) is not int or data["project_id"] != project_id:
        raise CheckError("PostHog snapshot belongs to a different project")
    if data["region"] != region:
        raise CheckError("PostHog snapshot belongs to a different region")
    if self_hosted and data["origin"] != issue_origin:
        raise CheckError("PostHog snapshot belongs to a different origin")
    limit, capped, rows = data["limit"], data["capped"], data["issues" if issue_page else "signals"]
    if (
        type(limit) is not int
        or not 1 <= limit <= 200
        or type(capped) is not bool
        or not isinstance(rows, list)
        or len(rows) > limit
        or (not issue_page and capped != (len(rows) == limit))
    ):
        raise CheckError("PostHog snapshot has invalid bounds or cap metadata")
    fetched = _date(data["fetched_at"])
    clock = now or datetime.now(UTC)
    if issue_page:
        if fetched > clock + timedelta(minutes=5) or clock - fetched > timedelta(
            hours=max_age_hours
        ):
            raise CheckError("PostHog snapshot is stale or future-dated; fetch a fresh snapshot")
        instance = issue_origin if self_hosted else region
        return (
            _issue_findings(artifact, rows, project_id, issue_origin, instance, fetched),
            capped,
            True,
        )
    start, end = (_date(data[k]) for k in ("window_start", "window_end"))
    if not start < end <= fetched or end - start > timedelta(hours=168):
        raise CheckError("PostHog snapshot has an invalid observation window")
    if fetched > clock + timedelta(minutes=5) or clock - end > timedelta(hours=max_age_hours):
        raise CheckError("PostHog snapshot is stale or future-dated; fetch a fresh snapshot")
    findings = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != SIGNAL_FIELDS:
            raise CheckError("PostHog snapshot contains unexpected signal fields")
        ident, run = _uuid(row["id"]), _uuid(row["run_id"])
        priority = row["severity"]
        if priority is not None and (not isinstance(priority, str) or priority not in SEVERITIES):
            raise CheckError("PostHog snapshot contains an invalid severity")
        emitted = _date(row["emitted_at"])
        if ident in seen or not start <= emitted < end:
            raise CheckError("PostHog snapshot contains duplicate or out-of-window emissions")
        seen.add(ident)
        source = (
            f"https://{HOSTS[region]}/api/projects/{project_id}/signals/scout/runs/{run}/emissions/"
        )
        found = _bundle.finding(
            "posthog.runtime_signal",
            SEVERITIES[priority] if priority is not None else "info",
            artifact.path,
            f"PostHog scout finding ({priority or 'priority not supplied'}); "
            "advisory runtime observation",
            confidence="low",
            category="runtime_signal",
            diagnostic=ident,
            context=f"posthog:{region}:{project_id}:{ident}",
            guidance=(
                f"Triage the observation in PostHog: {source} "
                "No source or revision correlation is asserted."
            ),
        )
        found["evidence"] = (
            f"Emission {ident}; observed {emitted.isoformat()}; fetched {fetched.isoformat()}"
        )
        findings.append(found)
    return findings, capped, False


def _issue_findings(
    artifact: _bundle.Artifact,
    rows: list[Any],
    project_id: int,
    origin: str,
    instance: str,
    fetched: datetime,
) -> list[dict[str, Any]]:
    findings = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "status", "first_seen"}:
            raise CheckError("PostHog snapshot contains unexpected issue fields")
        ident, status = _uuid(row["id"]), row["status"]
        if not isinstance(status, str) or status not in ISSUE_STATUSES:
            raise CheckError("PostHog snapshot contains an invalid issue status")
        first_seen = _date(row["first_seen"]) if row["first_seen"] is not None else None
        if ident in seen or (first_seen is not None and first_seen > fetched):
            raise CheckError("PostHog snapshot contains duplicate or future-dated issues")
        seen.add(ident)
        source = f"{origin}/api/projects/{project_id}/error_tracking/issues/{ident}/"
        found = _bundle.finding(
            "posthog.error_tracking_issue",
            "info",
            artifact.path,
            f"PostHog error tracking issue ({status})",
            confidence="low",
            category="runtime_signal",
            diagnostic=ident,
            context=f"posthog:error_tracking:{instance}:{project_id}:{ident}",
            guidance=f"Review the issue in PostHog: {source}",
        )
        first = first_seen.isoformat() if first_seen else "unknown"
        found["evidence"] = f"Issue {ident}; first seen {first}; fetched {fetched.isoformat()}"
        findings.append(found)
    return findings


def run(config: dict[str, Any]) -> Result:
    project_id = config["project_id"]
    snapshot = config["snapshot"]
    if not project_id or not snapshot:
        return Result(detail="not configured: set project_id, region and snapshot")
    region = config.get("region", "us")
    issue_origin = _configured_origin(region, config.get("origin", ""))
    if any(char in snapshot for char in "*?["):
        raise CheckError("PostHog snapshot must be one literal repository-relative path")
    artifacts = _bundle.find_artifacts([snapshot])
    if artifacts.missing or len(artifacts.found) != 1:
        return Result(
            detail="PostHog snapshot missing; use sarasec signals posthog or posthog-errors"
        )
    artifact = artifacts.found[0]
    findings, capped, issue_page = _parse_snapshot(
        artifact,
        project_id,
        region,
        config["max_age_hours"],
        None,
        issue_origin,
    )
    scope = "error tracking page" if issue_page else "scout window"
    detail = f"One PostHog {scope}; {len(findings)} observations; no static code analysis"
    if capped:
        detail = (
            "PostHog reports more error tracking issues; coverage is partial"
            if issue_page
            else "PostHog snapshot reached its row cap; window may be incomplete"
        )
    return Result(
        findings=findings,
        analyzed=0 if capped else 1,
        unit="pages" if issue_page else "windows",
        detail=detail,
        versions={"posthog-snapshot": artifacts.fingerprint()},
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
