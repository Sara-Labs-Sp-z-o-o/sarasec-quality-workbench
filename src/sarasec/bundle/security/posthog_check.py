"""Offline, advisory-only ingestion of minimal PostHog scout snapshots (no credentials)."""

from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import _bundle
from _bundle import CheckError, Result

HOSTS = {"us": "us.posthog.com", "eu": "eu.posthog.com"}
SEVERITIES = {"P0": "critical", "P1": "high", "P2": "medium", "P3": "low", "P4": "info"}
FIELDS = {
    "schema_version",
    "project_id",
    "region",
    "fetched_at",
    "window_start",
    "window_end",
    "limit",
    "capped",
    "signals",
}
SIGNAL_FIELDS = {"id", "run_id", "severity", "emitted_at"}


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


def parse_snapshot(
    artifact: _bundle.Artifact,
    project_id: int,
    region: str,
    max_age_hours: int,
    *,
    now: datetime | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Strictly validate every field before projecting only safe metadata into findings."""
    data = _bundle.parse_json(artifact)
    if not isinstance(data, dict) or set(data) != FIELDS:
        raise CheckError("not a minimal SaraSec PostHog snapshot (unexpected or missing fields)")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise CheckError("unsupported PostHog snapshot version")
    if type(data["project_id"]) is not int or data["project_id"] != project_id:
        raise CheckError("PostHog snapshot belongs to a different project")
    if data["region"] != region:
        raise CheckError("PostHog snapshot belongs to a different region")
    limit, capped, rows = data["limit"], data["capped"], data["signals"]
    if (
        type(limit) is not int
        or not 1 <= limit <= 200
        or type(capped) is not bool
        or not isinstance(rows, list)
        or len(rows) > limit
        or capped != (len(rows) == limit)
    ):
        raise CheckError("PostHog snapshot has invalid bounds or cap metadata")
    fetched, start, end = (_date(data[k]) for k in ("fetched_at", "window_start", "window_end"))
    clock = now or datetime.now(UTC)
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
    return findings, capped


def run(config: dict[str, Any]) -> Result:
    project_id = config["project_id"]
    snapshot = config["snapshot"]
    if not project_id or not snapshot:
        return Result(
            detail="not configured: set project_id, region and snapshot (sarasec signals posthog)"
        )
    if any(char in snapshot for char in "*?["):
        raise CheckError("PostHog snapshot must be one literal repository-relative path")
    artifacts = _bundle.find_artifacts([snapshot])
    if artifacts.missing or len(artifacts.found) != 1:
        return Result(detail="PostHog snapshot missing; fetch one with sarasec signals posthog")
    artifact = artifacts.found[0]
    findings, capped = parse_snapshot(
        artifact, project_id, config["region"], config["max_age_hours"]
    )
    return Result(
        findings=findings,
        analyzed=0 if capped else 1,
        unit="windows",
        detail=(
            "PostHog snapshot reached its row cap; window may be incomplete"
            if capped
            else f"One PostHog scout window; {len(findings)} observations; no static code analysis"
        ),
        versions={"posthog-snapshot": artifacts.fingerprint()},
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
