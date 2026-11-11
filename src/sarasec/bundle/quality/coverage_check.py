"""quality.coverage: ingest line-coverage reports (plugin protocol 1).

Accepted formats are coverage.py JSON (``coverage json``), Cobertura XML (``coverage xml``,
``pytest-cov``, Istanbul/c8 cobertura reporters) and LCOV (``lcov.info`` from Vitest, c8,
Istanbul). Anything else is refused. Line coverage is recomputed from the per-line data of every
report rather than trusting a total the report states, and reports are merged: a line counts as
covered when any report covers it.

Coverage shows which lines ran, not that the tests are meaningful, so a threshold is only a
declared floor. Changed-line coverage needs a baseline comparison and is not evaluated here.
Paths that cannot be mapped to this checkout still count toward the totals, as they were
measured, but cannot match a critical-path pattern.
"""

from __future__ import annotations

import os
import sys
from typing import Any

import _bundle
from _bundle import Artifact, CheckError, Result

HINT = (
    "not configured: set reports to coverage.py JSON, Cobertura XML or LCOV; "
    "changed-line coverage is not evaluated"
)
Lines = dict[str, dict[int, bool]]
_LCOV_TAGS = (
    "TN:", "SF:", "DA:", "FN:", "FNDA:", "FNF:", "FNH:", "BRDA:", "BRF:", "BRH:", "LF:", "LH:",
    "VER:",
)  # fmt: skip


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _mark(lines: Lines, path: str, number: int, covered: bool) -> None:
    per_file = lines.setdefault(path, {})
    per_file[number] = per_file.get(number, False) or covered


def _path(raw: str, root: str) -> str:
    return _bundle.locate(raw, root) or _bundle.clean(raw.replace("\\", "/"), _bundle.MAX_PATH)


def parse_coverage_json(artifact: Artifact, root: str) -> tuple[Lines, str | None]:
    data = _bundle.parse_json(artifact)
    files = data.get("files") if isinstance(data, dict) else None
    meta = data.get("meta") if isinstance(data, dict) else None
    if not isinstance(files, dict) or not isinstance(meta, dict):
        raise CheckError(f"{artifact.path} is not a coverage.py JSON report")
    lines: Lines = {}
    for name, entry in files.items():
        executed = entry.get("executed_lines") if isinstance(entry, dict) else None
        missing = entry.get("missing_lines") if isinstance(entry, dict) else None
        if not isinstance(executed, list) or not isinstance(missing, list):
            raise CheckError(f"{artifact.path}: {_bundle.clean(name, 80)} has no per-line data")
        path = _path(name, root)
        lines.setdefault(path, {})
        for covered, numbers in ((True, executed), (False, missing)):
            for number in numbers:
                if _int(number) is None or number < 1:
                    raise CheckError(f"{artifact.path}: invalid line number in {path}")
                _mark(lines, path, number, covered)
    version = meta.get("version")
    return lines, version if isinstance(version, str) else None


def parse_cobertura(artifact: Artifact, root: str) -> tuple[Lines, str | None]:
    tree = _bundle.parse_xml(artifact)
    if tree.tag != "coverage":
        raise CheckError(f"{artifact.path} is not a Cobertura XML report")
    sources = [(s.text or "").strip() for s in tree.iter("source")]
    lines: Lines = {}
    for cls in tree.iter("class"):
        filename = cls.get("filename")
        if not filename:
            raise CheckError(f"{artifact.path}: a class has no filename")
        path = _path(filename, root)
        if not os.path.isfile(os.path.join(root, path)):  # relative to a <source> directory
            for source in sources:
                joined = _bundle.locate(f"{source}/{filename}", root)
                if joined and os.path.isfile(os.path.join(root, joined)):
                    path = joined
                    break
        lines.setdefault(path, {})
        for line in cls.iter("line"):
            number, hits = _int_attr(line.get("number")), _int_attr(line.get("hits"))
            if number is None or number < 1 or hits is None:
                raise CheckError(f"{artifact.path}: a line entry in {path} is malformed")
            _mark(lines, path, number, hits > 0)
    return lines, tree.get("version")


def _int_attr(value: str | None) -> int | None:
    return int(value) if value is not None and value.isdigit() else None


def parse_lcov(artifact: Artifact, root: str) -> tuple[Lines, str | None]:
    lines: Lines = {}
    current: str | None = None
    try:
        text = artifact.data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CheckError(f"{artifact.path} is not an LCOV report") from exc
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if line == "end_of_record":
            current = None
        elif line.startswith("SF:"):
            current = _path(line[3:], root)
            lines.setdefault(current, {})
        elif line.startswith("DA:"):
            fields = line[3:].split(",")
            at, hits = _int_attr(fields[0]), _int_attr(fields[1] if len(fields) > 1 else None)
            if current is None or at is None or at < 1 or hits is None:
                raise CheckError(f"{artifact.path}: line {number} is not a valid LCOV DA record")
            _mark(lines, current, at, hits > 0)
        elif not line.startswith(_LCOV_TAGS):
            raise CheckError(f"{artifact.path}: line {number} is not LCOV")
    return lines, None


def parse_report(artifact: Artifact, root: str) -> tuple[Lines, str | None]:
    head = artifact.data.lstrip()[:1]
    if head == b"{":
        return parse_coverage_json(artifact, root)
    if head == b"<":
        return parse_cobertura(artifact, root)
    return parse_lcov(artifact, root)


def percent(covered: int, total: int) -> str:
    tenths = covered * 1000 // total
    return f"{tenths // 10}.{tenths % 10}%"


def run(config: dict[str, Any]) -> Result:
    patterns = _bundle.option_paths(config, "reports")
    if not patterns:
        return Result(unit="lines", detail=HINT)
    minimum = _percent_setting(config, "min_line_percent")
    critical_minimum = _percent_setting(config, "min_critical_percent")
    critical = _bundle.option_paths(config, "critical_paths")
    root = os.getcwd()
    artifacts = _bundle.find_artifacts(patterns)
    merged: Lines = {}
    version: str | None = None
    for artifact in artifacts.found:
        lines, seen = parse_report(artifact, root)
        version = version or seen
        for path, per_line in lines.items():
            merged.setdefault(path, {})
            for number, covered in per_line.items():
                _mark(merged, path, number, covered)
    versions = {"coverage-reports": artifacts.fingerprint()} if artifacts.found else {}
    total = sum(len(v) for v in merged.values())
    covered = sum(sum(v.values()) for v in merged.values())
    where = artifacts.found[0].path if artifacts.found else "<no report>"
    findings: list[dict[str, Any]] = []
    if total and minimum and covered * 100 < minimum * total:
        findings.append(
            _bundle.finding(
                "coverage.below-threshold",
                "medium",
                where,
                f"line coverage {percent(covered, total)} is below the declared minimum "
                f"{minimum}% ({covered} of {total} lines)",
            )
        )
    for pattern in critical:
        _bundle.safe_relative(pattern)
        matched = {p: v for p, v in merged.items() if v and _bundle.glob_match(pattern, p)}
        if not matched:
            findings.append(
                _bundle.finding(
                    "coverage.critical-path-missing",
                    "medium",
                    where,
                    f"critical path {pattern} has no measurable lines in the reports",
                    symbol=pattern,
                )
            )
            continue
        crit_total = sum(len(v) for v in matched.values())
        crit_covered = sum(sum(v.values()) for v in matched.values())
        if crit_total and critical_minimum and crit_covered * 100 < critical_minimum * crit_total:
            findings.append(
                _bundle.finding(
                    "coverage.critical-below-threshold",
                    "medium",
                    where,
                    f"critical path {pattern} line coverage {percent(crit_covered, crit_total)} "
                    f"is below the declared minimum {critical_minimum}%",
                    symbol=pattern,
                )
            )
    if artifacts.missing:
        detail, analyzed = _bundle.unreadable(artifacts.missing, "coverage"), 0
    elif not total:
        detail, analyzed = "the reports contain no measurable lines", 0
    else:
        detail = (
            f"line coverage {percent(covered, total)} ({covered}/{total}) in "
            f"{len(artifacts.found)} report(s); changed lines not evaluated"
        )
        analyzed = total
    return Result(
        findings=findings,
        analyzed=analyzed,
        unit="lines",
        detail=detail,
        tool_version=version,
        versions=versions,
    )


def _percent_setting(config: dict[str, Any], name: str) -> int:
    value = config.get(name, 0)
    if _int(value) is None or not 0 <= value <= 100:
        raise CheckError(f"setting {name} must be an integer from 0 to 100")
    return int(value)


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
