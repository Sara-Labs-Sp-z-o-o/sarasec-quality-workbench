"""quality.coverage: ingest line and branch coverage reports (plugin protocol 1).

Accepted formats are coverage.py JSON (``coverage json``), Cobertura XML (``coverage xml``,
``pytest-cov``, Istanbul/c8 cobertura reporters) and LCOV (``lcov.info`` from Vitest, c8,
Istanbul). Anything else is refused. Line coverage is recomputed from the per-line data of every
report rather than trusting a total the report states, and reports are merged: a line counts as
covered when any report covers it. Branch thresholds additionally use per-branch data
from coverage.py JSON or LCOV.

Coverage shows which lines ran, not that the tests are meaningful, so a threshold is only a
declared floor. Changed-line coverage uses a separately supplied head-line scope.
Paths that cannot be mapped to this checkout still count toward the totals, as they were
measured, but cannot match a critical-path pattern.
"""

from __future__ import annotations

import json
import os
import re
import sys
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from typing import Any

import _bundle
from _bundle import Artifact, CheckError, Result

HINT = (
    "not configured: set reports to coverage.py JSON, Cobertura XML or LCOV; "
    "changed-line coverage is not evaluated"
)
type Lines = dict[str, dict[int, bool]]
type Arcs = dict[tuple[int, int], bool]
_LCOV_TAGS = (
    "TN:", "SF:", "DA:", "FN:", "FNDA:", "FNF:", "FNH:", "BRDA:", "BRF:", "BRH:", "LF:", "LH:",
    "VER:", "FNL:", "FNA:", "MCDC:", "MCDCF:", "MCDCH:", "MCF:", "MCH:",
)  # fmt: skip


_LCOV_BRANCH_BLOCK = re.compile(r"[ef]?(U?)([0-9]+)(?:\^([0-9]+))?")


@dataclass
class FileBranches:
    total: int
    arcs: Arcs
    lcov_missing: int | None = None

    @property
    def missing(self) -> int:
        if self.lcov_missing is not None:
            return self.lcov_missing
        return len(self.arcs) - sum(self.arcs.values())


@dataclass
class CoverageReport:
    lines: Lines
    version: str | None
    branches: dict[str, FileBranches] | None = None


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _mark(lines: Lines, path: str, number: int, covered: bool) -> None:
    per_file = lines.setdefault(path, {})
    per_file[number] = per_file.get(number, False) or covered


def _read_file_branches(entry: dict[str, Any], path: str, report_path: str) -> FileBranches | None:
    if "executed_branches" not in entry and "missing_branches" not in entry:
        return None
    arcs: Arcs = {}
    for covered, key in ((True, "executed_branches"), (False, "missing_branches")):
        pairs = entry.get(key)
        if not isinstance(pairs, list):
            raise CheckError(f"{report_path}: invalid {key} in {path}")
        for pair in pairs:
            if not isinstance(pair, list) or len(pair) != 2:
                raise CheckError(f"{report_path}: invalid branch pair in {path}")
            start, end = _int(pair[0]), _int(pair[1])
            if start is None or start < 1 or not end:
                raise CheckError(f"{report_path}: invalid branch line number in {path}")
            if (start, end) in arcs:
                raise CheckError(f"{report_path}: repeated branch pair in {path}")
            arcs[start, end] = covered
    summary = entry.get("summary")
    if not isinstance(summary, dict):
        return None
    total, missing = _int(summary.get("num_branches")), _int(summary.get("missing_branches"))
    if total is None or missing is None or not 0 <= missing <= total:
        return None
    if missing != len(arcs) - sum(arcs.values()):
        return None
    return FileBranches(total, arcs)


def _merge_branches(dest: dict[str, FileBranches], source: dict[str, FileBranches]) -> str | None:
    for path, report in source.items():
        current = dest.get(path)
        if current is None:
            dest[path] = report
            continue
        if (
            current.total != report.total
            or current.lcov_missing is not None
            or report.lcov_missing is not None
        ):
            return path
        for arc, covered in report.arcs.items():
            current.arcs[arc] = current.arcs.get(arc, False) or covered
        if current.missing > current.total:
            return path
    return None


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
    branches: dict[str, FileBranches] = {}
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
        if read_branches:
            file_branches = _read_file_branches(entry, path, artifact.path)
            if file_branches is None or path in branches:
                complete_branches = False
            else:
                branches[path] = file_branches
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
    if value is None or not value.isdecimal():
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _lcov_file_branches(records: list[str], report: str, path: str) -> FileBranches | None:
    branches: dict[tuple[int, int, str], tuple[bool, bool]] = {}
    block_locations: dict[tuple[int, int], int] = {}
    summary: dict[str, int] = {}
    for record in records:
        tag, _, value = record.partition(":")
        if tag != "BRDA":
            count = _int_attr(value)
            if count is None or tag in summary:
                raise CheckError(f"{report}: invalid LCOV {tag} record in {path}")
            summary[tag] = count
            continue
        fields = value.split(",", 2)
        if len(fields) != 3:
            raise CheckError(f"{report}: invalid LCOV BRDA record in {path}")
        line, block, tail = fields
        branch, separator, taken = tail.rpartition(",")
        at = _int_attr(line)
        block_match = _LCOV_BRANCH_BLOCK.fullmatch(block)
        hits = 0 if taken == "-" else _int_attr(taken)
        if at is None or at < 1 or not separator or not branch or hits is None:
            raise CheckError(f"{report}: invalid LCOV BRDA record in {path}")
        if block_match is None:
            return None
        unreachable, raw_block, raw_location = block_match.groups()
        block_id = _int_attr(raw_block)
        location = at if raw_location is None else _int_attr(raw_location)
        if block_id is None or location is None or location < 1 or abs(at - location) > 127:
            return None
        if block_locations.setdefault((at, block_id), location) != location:
            return None
        if unreachable and hits:
            return None
        key = (at, block_id, branch)
        if key in branches:
            raise CheckError(f"{report}: repeated LCOV branch record in {path}")
        branches[key] = hits > 0, bool(unreachable)
    measured = [hit for hit, unreachable in branches.values() if not unreachable]
    total, hit = len(measured), sum(measured)
    if branches and not total and not summary:
        # LCOV may emit unreachable edges without branch summaries when all are excluded.
        return FileBranches(0, {}, lcov_missing=0)
    if summary.get("BRF") != total or summary.get("BRH", 0 if not branches else None) != hit:
        return None
    return FileBranches(total, {}, lcov_missing=total - hit)


def parse_lcov(artifact: Artifact, root: str, *, collect_branches: bool = False) -> CoverageReport:
    lines: Lines = {}
    current: str | None = None
    branch_records: list[str] = []
    branches: dict[str, FileBranches] = {}
    complete_branches = collect_branches
    try:
        text = artifact.data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CheckError(f"{artifact.path} is not an LCOV report") from exc
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        if line == "end_of_record":
            if collect_branches and current is not None:
                file_branches = _lcov_file_branches(branch_records, artifact.path, current)
                if file_branches is None or current in branches:
                    complete_branches = False
                else:
                    branches[current] = file_branches
            branch_records.clear()
            current = None
        elif line.startswith("SF:"):
            if collect_branches and (current is not None or not line[3:].strip()):
                complete_branches = False
            branch_records.clear()
            current = _path(line[3:], root)
            lines.setdefault(current, {})
        elif line.startswith("DA:"):
            fields = line[3:].split(",")
            at, hits = _int_attr(fields[0]), _int_attr(fields[1] if len(fields) > 1 else None)
            if current is None or at is None or at < 1 or hits is None:
                raise CheckError(f"{artifact.path}: line {number} is not a valid LCOV DA record")
            _mark(lines, current, at, hits > 0)
        elif collect_branches and line.startswith(("BRDA:", "BRF:", "BRH:")):
            if current is None:
                raise CheckError(f"{artifact.path}: line {number} has no LCOV source record")
            branch_records.append(line)
        elif not line.startswith(_LCOV_TAGS):
            raise CheckError(f"{artifact.path}: line {number} is not LCOV")
    if current is not None:
        complete_branches = False
    return CoverageReport(lines, None, branches if complete_branches and branches else None)


def parse_report(
    artifact: Artifact, root: str, *, collect_branches: bool = False
) -> CoverageReport:
    head = artifact.data.lstrip()[:1]
    if head == b"{":
        return parse_coverage_json(artifact, root, collect_branches=collect_branches)
    if head == b"<":
        return parse_cobertura(artifact, root)
    return parse_lcov(artifact, root, collect_branches=collect_branches)


def percent(covered: int, total: int) -> str:
    tenths = covered * 1000 // total
    return f"{tenths // 10}.{tenths % 10}%"


def _scope_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for key, value in pairs:
        if key in values:
            raise ValueError("duplicate scope key")
        values[key] = value
    return values


def _read_changed_scope(artifact: Artifact) -> dict[str, list[tuple[int, int]]]:
    try:
        data = json.loads(artifact.data.decode("utf-8"), object_pairs_hook=_scope_object)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CheckError(f"{artifact.path} is not valid changed-line scope JSON") from exc
    if (
        not isinstance(data, dict)
        or _int(data.get("schema_version")) != 1
        or not isinstance(files := data.get("files"), dict)
    ):
        raise CheckError(f"{artifact.path} is not a version 1 changed-line scope")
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
            start, end = _int(pair[0]), _int(pair[1])
            if start is None or end is None or not previous_end < start <= end:
                raise CheckError(f"{artifact.path} contains overlapping or invalid line ranges")
            spans.append((start, end))
            previous_end = end
        scope[path] = spans
    return scope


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
    scope = _read_changed_scope(artifact)
    versions["changed-line-scope"] = artifacts.fingerprint()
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
    patterns = _bundle.option_paths(config, "reports")
    if not patterns:
        return Result(unit="lines", detail=HINT)
    minimum = _percent_setting(config, "min_line_percent")
    branch_minimum = _percent_setting(config, "min_branch_percent")
    changed_minimum = _percent_setting(config, "min_changed_line_percent")
    critical_minimum = _percent_setting(config, "min_critical_percent")
    critical = _bundle.option_paths(config, "critical_paths")
    root = os.getcwd()
    artifacts = _bundle.find_artifacts(patterns)
    merged: Lines = {}
    merged_branches: dict[str, FileBranches] = {}
    missing_branch_reports: list[str] = []
    conflicting_paths: list[str] = []
    version: str | None = None
    for artifact in artifacts.found:
        report = parse_report(artifact, root, collect_branches=bool(branch_minimum))
        version = version or report.version
        for path, lines in report.lines.items():
            merged.setdefault(path, {})
            for number, covered in lines.items():
                _mark(merged, path, number, covered)
        if branch_minimum:
            if report.branches is None:
                missing_branch_reports.append(artifact.path)
            elif (conflict := _merge_branches(merged_branches, report.branches)) is not None:
                conflicting_paths.append(conflict)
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
        branch_total = sum(report.total for report in merged_branches.values())
        if missing_branch_reports:
            missing = ", ".join(missing_branch_reports)
            branch_gap = (
                f"per-branch data unavailable in {missing}; "
                "use branch-enabled coverage.py JSON or LCOV"
            )
        elif conflicting_paths:
            branch_gap = f"incompatible branch data for {', '.join(conflicting_paths)}"
        elif not branch_total:
            branch_gap = "the reports contain no measurable branches"
        else:
            # Coverage.py can omit suppressed exits from both lists and include
            # unexpected executed exits. Only its static total and missing pairs
            # determine the denominator and how many branches are still uncovered.
            branch_missing = sum(report.missing for report in merged_branches.values())
            branch_covered = branch_total - branch_missing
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
    changed_detail, changed_gap = "changed lines not evaluated", ""
    if changed_minimum and not artifacts.missing:
        changed_detail, changed_gap = _changed_coverage(
            config, merged, changed_minimum, findings, versions
        )
    if artifacts.missing:
        detail, analyzed = _bundle.unreadable(artifacts.missing, "coverage"), 0
    elif not total:
        detail, analyzed = "the reports contain no measurable lines", 0
    elif branch_gap or changed_gap:
        detail, analyzed = "; ".join(gap for gap in (branch_gap, changed_gap) if gap), 0
    else:
        detail = (
            f"line coverage {percent(covered, total)} ({covered}/{total}) in "
            f"{len(artifacts.found)} report(s){branch_detail}; {changed_detail}"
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
