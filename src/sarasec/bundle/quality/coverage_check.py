"""quality.coverage: ingest line and branch coverage reports (plugin protocol 1).

Accepted formats are coverage.py JSON (``coverage json``), Cobertura XML (``coverage xml``,
``pytest-cov``, Istanbul/c8 cobertura reporters) and LCOV (``lcov.info`` from Vitest, c8,
Istanbul). Anything else is refused. Line coverage is recomputed from the per-line data of every
report rather than trusting a total the report states, and reports are merged: a line counts as
covered when any report covers it. Branch thresholds additionally use per-branch data
from coverage.py JSON and merge matching source and destination pairs.

Coverage shows which lines ran, not that the tests are meaningful, so a threshold is only a
declared floor. Changed-line coverage needs a baseline comparison and is not evaluated here.
Paths that cannot be mapped to this checkout still count toward the totals, as they were
measured, but cannot match a critical-path pattern.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from typing import Any

import _bundle
from _bundle import Artifact, CheckError, Result

HINT = (
    "not configured: set reports to coverage.py JSON, Cobertura XML or LCOV; "
    "changed-line coverage is not evaluated"
)
type Lines = dict[str, dict[int, bool]]
type Branches = dict[str, dict[tuple[int, int], bool]]
_LCOV_TAGS = (
    "TN:", "SF:", "DA:", "FN:", "FNDA:", "FNF:", "FNH:", "BRDA:", "BRF:", "BRH:", "LF:", "LH:",
    "VER:",
)  # fmt: skip


@dataclass
class CoverageReport:
    lines: Lines
    version: str | None
    branches: Branches | None = None


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _mark[K](measurements: dict[str, dict[K, bool]], path: str, key: K, covered: bool) -> None:
    per_file = measurements.setdefault(path, {})
    per_file[key] = per_file.get(key, False) or covered


def _merge[K](dest: dict[str, dict[K, bool]], source: dict[str, dict[K, bool]]) -> None:
    for path, per_file in source.items():
        dest.setdefault(path, {})
        for key, covered in per_file.items():
            _mark(dest, path, key, covered)


def _read_file_branches(
    entry: dict[str, Any], branches: Branches, path: str, report_path: str
) -> bool:
    if "executed_branches" not in entry and "missing_branches" not in entry:
        return False
    for covered, key in ((True, "executed_branches"), (False, "missing_branches")):
        arcs = entry.get(key)
        if not isinstance(arcs, list):
            raise CheckError(f"{report_path}: invalid {key} in {path}")
        for arc in arcs:
            if not isinstance(arc, list) or len(arc) != 2:
                raise CheckError(f"{report_path}: invalid branch pair in {path}")
            start, end = _int(arc[0]), _int(arc[1])
            if start is None or start < 1 or not end:
                raise CheckError(f"{report_path}: invalid branch line number in {path}")
            _mark(branches, path, (start, end), covered)
    return True


def _path(raw: str, root: str) -> str:
    return _bundle.locate(raw, root) or _bundle.clean(raw.replace("\\", "/"), _bundle.MAX_PATH)


def parse_coverage_json(
    artifact: Artifact, root: str, *, collect_branches: bool = False
) -> CoverageReport:
    data = _bundle.parse_json(artifact)
    files = data.get("files") if isinstance(data, dict) else None
    meta = data.get("meta") if isinstance(data, dict) else None
    if not isinstance(files, dict) or not isinstance(meta, dict):
        raise CheckError(f"{artifact.path} is not a coverage.py JSON report")
    lines: Lines = {}
    branches: Branches = {}
    read_branches = collect_branches and meta.get("branch_coverage") is True
    complete_branches = read_branches
    for name, entry in files.items():
        if not isinstance(entry, dict):
            raise CheckError(f"{artifact.path}: {_bundle.clean(name, 80)} has no per-line data")
        executed, missing = entry.get("executed_lines"), entry.get("missing_lines")
        if not isinstance(executed, list) or not isinstance(missing, list):
            raise CheckError(f"{artifact.path}: {_bundle.clean(name, 80)} has no per-line data")
        path = _path(name, root)
        lines.setdefault(path, {})
        for covered, numbers in ((True, executed), (False, missing)):
            for number in numbers:
                if _int(number) is None or number < 1:
                    raise CheckError(f"{artifact.path}: invalid line number in {path}")
                _mark(lines, path, number, covered)
        if read_branches and not _read_file_branches(entry, branches, path, artifact.path):
            complete_branches = False
    version = meta.get("version")
    return CoverageReport(
        lines,
        version if isinstance(version, str) else None,
        branches if complete_branches else None,
    )


def parse_cobertura(artifact: Artifact, root: str) -> CoverageReport:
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
    return CoverageReport(lines, tree.get("version"))


def _int_attr(value: str | None) -> int | None:
    return int(value) if value is not None and value.isdigit() else None


def parse_lcov(artifact: Artifact, root: str) -> CoverageReport:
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
    return CoverageReport(lines, None)


def parse_report(
    artifact: Artifact, root: str, *, collect_branches: bool = False
) -> CoverageReport:
    head = artifact.data.lstrip()[:1]
    if head == b"{":
        return parse_coverage_json(artifact, root, collect_branches=collect_branches)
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
    branch_minimum = _percent_setting(config, "min_branch_percent")
    critical_minimum = _percent_setting(config, "min_critical_percent")
    critical = _bundle.option_paths(config, "critical_paths")
    root = os.getcwd()
    artifacts = _bundle.find_artifacts(patterns)
    merged: Lines = {}
    merged_branches: Branches = {}
    missing_branch_reports: list[str] = []
    version: str | None = None
    for artifact in artifacts.found:
        report = parse_report(artifact, root, collect_branches=bool(branch_minimum))
        version = version or report.version
        _merge(merged, report.lines)
        if branch_minimum:
            if report.branches is None:
                missing_branch_reports.append(artifact.path)
            else:
                _merge(merged_branches, report.branches)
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
    branch_detail = ""
    branch_gap = ""
    if branch_minimum and not artifacts.missing:
        branch_total = sum(len(arcs) for arcs in merged_branches.values())
        if missing_branch_reports:
            missing = ", ".join(missing_branch_reports)
            branch_gap = (
                f"per-branch data unavailable in {missing}; use coverage.py JSON with branches"
            )
        elif not branch_total:
            branch_gap = "the reports contain no measurable branches"
        else:
            branch_covered = sum(sum(arcs.values()) for arcs in merged_branches.values())
            branch_percent = percent(branch_covered, branch_total)
            branch_detail = f"; branch coverage {branch_percent} ({branch_covered}/{branch_total})"
            if branch_covered * 100 < branch_minimum * branch_total:
                findings.append(
                    _bundle.finding(
                        "coverage.branch-below-threshold",
                        "medium",
                        where,
                        f"branch coverage {branch_percent} is below the declared minimum "
                        f"{branch_minimum}% ({branch_covered} of {branch_total} branches)",
                    )
                )
    if artifacts.missing:
        detail, analyzed = _bundle.unreadable(artifacts.missing, "coverage"), 0
    elif not total:
        detail, analyzed = "the reports contain no measurable lines", 0
    elif branch_gap:
        detail, analyzed = branch_gap, 0
    else:
        detail = (
            f"line coverage {percent(covered, total)} ({covered}/{total}) in "
            f"{len(artifacts.found)} report(s){branch_detail}; changed lines not evaluated"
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
