"""Compare line coverage from two comparable coverage.py JSON reports."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import _bundle
from _bundle import Artifacts, CheckError, Result
from coverage_check import parse_coverage_json, percent, percent_setting


def _report(config: dict[str, Any], key: str) -> Artifacts:
    path = config.get(key, "")
    if not isinstance(path, str) or any(char in path for char in "*?["):
        raise CheckError(f"setting {key} must name one literal coverage report")
    return _bundle.find_artifacts([path])


def run(config: dict[str, Any]) -> Result:
    if not config.get("base_report") or not config.get("head_report"):
        return Result(unit="lines", detail="set base_report and head_report to coverage.py JSON")
    maximum = percent_setting(config, "max_drop_points")
    base = _report(config, "base_report")
    head = _report(config, "head_report")
    if not base.found or not head.found:
        return Result(
            unit="lines", detail=_bundle.unreadable(base.missing + head.missing, "coverage")
        )
    (previous,) = base.found
    (current,) = head.found
    if Path(previous.path).samefile(current.path):
        raise CheckError("base and head coverage must be distinct report files")

    versions = {
        "coverage-regression-base": base.fingerprint(),
        "coverage-regression-head": head.fingerprint(),
    }
    root = os.getcwd()
    try:
        before = parse_coverage_json(previous, root, collect_statements=True)
        after = parse_coverage_json(current, root, collect_statements=True)
    except CheckError as exc:
        return Result(unit="lines", detail=str(exc), versions=versions)
    if (
        not before.version
        or before.version != after.version
        or not before.format_version
        or before.format_version < 1
        or before.format_version != after.format_version
        or before.branch_coverage is None
        or before.branch_coverage != after.branch_coverage
    ):
        return Result(
            unit="lines",
            detail="coverage.py version, format or branch mode differs or is missing",
            versions=versions,
        )
    old, new = before.statement_counts, after.statement_counts
    if old is None or new is None or old.keys() != new.keys():
        return Result(
            unit="lines",
            detail="coverage line evidence or file scope is not comparable",
            versions=versions,
        )
    old_total = sum(total for _, total in old.values())
    new_total = sum(total for _, total in new.values())
    if not old_total or not new_total:
        return Result(
            unit="lines", detail="both coverage reports must measure lines", versions=versions
        )

    old_hit = sum(hit for hit, _ in old.values())
    new_hit = sum(hit for hit, _ in new.values())
    detail = (
        f"line coverage {percent(old_hit, old_total)} → {percent(new_hit, new_total)} "
        f"({old_hit}/{old_total} → {new_hit}/{new_total} lines)"
    )
    drop = 100 * (old_hit * new_total - new_hit * old_total)
    findings = []
    if drop > maximum * old_total * new_total:
        findings.append(
            _bundle.finding(
                "coverage.line-regression",
                "medium",
                current.path,
                f"{detail} exceeds the allowed drop of {maximum} percentage points",
            )
        )
    return Result(
        findings=findings,
        analyzed=new_total,
        unit="lines",
        detail=detail,
        tool_version=after.version,
        versions=versions,
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
