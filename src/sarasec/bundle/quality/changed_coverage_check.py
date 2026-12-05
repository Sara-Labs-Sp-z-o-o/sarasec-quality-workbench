"""quality changed-line coverage: check a versioned head scope against CI artifacts."""

from __future__ import annotations

import json
import os
import re
import sys
from bisect import bisect_left, bisect_right
from typing import Any

import _bundle
from _bundle import Artifact, CheckError, Result
from coverage_check import Lines, integer_value, merge_lines, parse_report, percent, percent_setting


def _scope_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for key, value in pairs:
        if key in values:
            raise ValueError("duplicate scope key")
        values[key] = value
    return values


def _read_changed_scope(artifact: Artifact) -> tuple[dict[str, list[tuple[int, int]]], str | None]:
    try:
        data = json.loads(artifact.data.decode("utf-8"), object_pairs_hook=_scope_object)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CheckError(f"{artifact.path} is not valid changed-line scope JSON") from exc
    if (
        not isinstance(data, dict)
        or integer_value(data.get("schema_version")) != 1
        or not isinstance(files := data.get("files"), dict)
    ):
        raise CheckError(f"{artifact.path} is not a version 1 changed-line scope")
    revision = data.get("revision")
    if "revision" in data and (
        not isinstance(revision, str)
        or not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", revision)
    ):
        raise CheckError(f"{artifact.path} has an invalid changed-line scope revision")
    scope: dict[str, list[tuple[int, int]]] = {}
    for path, ranges in files.items():
        if _bundle.safe_relative(path).removeprefix("./") != path:
            raise CheckError(f"{artifact.path} contains a noncanonical scope path")
        if not isinstance(ranges, list) or not ranges:
            raise CheckError(f"{artifact.path} contains missing or invalid line ranges")
        spans: list[tuple[int, int]] = []
        previous_end = 0
        for pair in ranges:
            if not isinstance(pair, list) or len(pair) != 2:
                raise CheckError(f"{artifact.path} contains an invalid line range")
            start, end = integer_value(pair[0]), integer_value(pair[1])
            if start is None or end is None or not previous_end < start <= end:
                raise CheckError(f"{artifact.path} contains overlapping or invalid line ranges")
            spans.append((start, end))
            previous_end = end
        scope[path] = spans
    return scope, revision


def _changed_counts(merged: Lines, scope: dict[str, list[tuple[int, int]]]) -> tuple[int, int]:
    total = hit = 0
    for path, ranges in scope.items():
        lines = merged[path]
        numbers = sorted(lines)
        for start, end in ranges:
            lower = bisect_left(numbers, start)
            upper = bisect_right(numbers, end, lower)
            total += upper - lower
            hit += sum(lines[number] for number in numbers[lower:upper])
    return hit, total


def _changed_coverage(
    config: dict[str, Any],
    merged: Lines,
    floor: int,
    findings: list[dict[str, Any]],
    versions: dict[str, str],
) -> tuple[str, str]:
    path = config.get("changed_scope", "")
    if not isinstance(path, str) or any(c in path for c in "*?["):
        raise CheckError("setting changed_scope must be one literal artifact path")
    if not path:
        return "", "min_changed_line_percent requires a changed_scope artifact"
    artifacts = _bundle.find_artifacts([path])
    if not artifacts.found:
        return "", _bundle.unreadable(artifacts.missing, "changed-line scope")
    (artifact,) = artifacts.found
    try:
        scope, revision = _read_changed_scope(artifact)
    except CheckError as exc:
        return "", str(exc)
    versions["changed-line-scope"] = artifacts.fingerprint()
    if revision is not None:
        versions["changed-line-scope-revision"] = revision
    head = os.environ.get("SARASEC_RUN_HEAD_SHA")
    if head is not None and revision != head:
        return "", "Changed-line scope revision does not match the run head"
    missing = sorted(scope.keys() - merged.keys())
    if missing:
        return "", f"changed paths missing from coverage reports: {', '.join(missing)}"
    covered, total = _changed_counts(merged, scope)
    if not total:
        return "no measured head lines changed", ""
    percentage = percent(covered, total)
    if covered * 100 < floor * total:
        findings.append(
            _bundle.finding(
                "coverage.changed-line-below-threshold",
                "medium",
                artifact.path,
                f"changed-line coverage {percentage} is below the declared minimum "
                f"{floor}% ({covered} of {total} changed lines)",
            )
        )
    return f"changed-line coverage {percentage} ({covered}/{total})", ""


def run(config: dict[str, Any]) -> Result:
    floor = percent_setting(config, "min_changed_line_percent")
    patterns = _bundle.option_paths(config, "reports")
    if not patterns or not floor:
        return Result(unit="lines", detail="set reports and min_changed_line_percent")
    artifacts = _bundle.find_artifacts(patterns)
    if artifacts.missing:
        return Result(unit="lines", detail=_bundle.unreadable(artifacts.missing, "coverage"))
    versions = {"changed-line-coverage-reports": artifacts.fingerprint()}
    root = os.getcwd()
    checked: Lines = {}
    incomplete: list[str] = []
    version: str | None = None
    for artifact in artifacts.found:
        report = parse_report(artifact, root, verify_lines=True)
        version = version or report.version
        if report.checked_lines is None:
            incomplete.append(artifact.path)
        else:
            merge_lines(checked, report.checked_lines)
    if incomplete:
        unavailable = ", ".join(incomplete)
        return Result(
            unit="lines",
            detail=f"changed-line coverage evidence unavailable in {unavailable}",
            versions=versions,
            tool_version=version,
        )
    findings: list[dict[str, Any]] = []
    detail, gap = _changed_coverage(config, checked, floor, findings, versions)
    analyzed = sum(len(file) for file in checked.values())
    return Result(
        findings=findings,
        analyzed=0 if gap else analyzed,
        unit="lines",
        detail=gap or detail,
        versions=versions,
        tool_version=version,
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
