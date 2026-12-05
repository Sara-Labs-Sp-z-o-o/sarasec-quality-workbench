"""quality.coverage: ingest line and branch coverage reports (plugin protocol 1).

Accepted formats are coverage.py JSON (``coverage json``), Cobertura XML (``coverage xml``,
``pytest-cov``, Istanbul/c8 cobertura reporters) and LCOV (``lcov.info`` from Vitest, c8,
Istanbul). Anything else is refused. Line coverage is recomputed from the per-line data of every
report rather than trusting a total the report states, and reports are merged: a line counts as
covered when any report covers it. Branch thresholds additionally use per-branch data
from coverage.py JSON or LCOV.

Coverage shows which lines ran, not that the tests are meaningful, so a threshold is only a
declared floor. The changed-line check also uses these artifact readers.
Paths that cannot be mapped to this checkout still count toward the totals, as they were
measured, but cannot match a critical-path pattern.
"""

from __future__ import annotations

import os
import re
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
    checked_lines: Lines | None = None
    format_version: int | None = None
    branch_coverage: bool | None = None
    statement_counts: dict[str, tuple[int, int]] | None = None


def integer_value(value: object) -> int | None:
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
            start, end = integer_value(pair[0]), integer_value(pair[1])
            if start is None or start < 1 or not end:
                raise CheckError(f"{report_path}: invalid branch line number in {path}")
            if (start, end) in arcs:
                raise CheckError(f"{report_path}: repeated branch pair in {path}")
            arcs[start, end] = covered
    summary = entry.get("summary")
    if not isinstance(summary, dict):
        return None
    total, missing = (
        integer_value(summary.get("num_branches")),
        integer_value(summary.get("missing_branches")),
    )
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


def _json_included_lines(entry: dict[str, Any]) -> tuple[set[int], set[int]] | None:
    excluded = entry.get("excluded_lines", [])
    if not isinstance(excluded, list) or any(
        integer_value(line) is None or line < 1 for line in excluded
    ):
        return None
    covered = set(entry["executed_lines"]) - set(excluded)
    missing = set(entry["missing_lines"]) - set(excluded)
    if covered & missing:
        return None
    return covered, missing


def _json_checked_lines(entry: dict[str, Any]) -> dict[int, bool] | None:
    included = _json_included_lines(entry)
    if included is None:
        return None
    covered, missing = included
    summary = entry.get("summary", {})
    if not isinstance(summary, dict) or any(
        name in summary and integer_value(summary[name]) != expected
        for name, expected in (
            ("num_statements", len(covered) + len(missing)),
            ("covered_lines", len(covered)),
            ("missing_lines", len(missing)),
        )
    ):
        return None
    return dict.fromkeys(covered, True) | dict.fromkeys(missing, False)


def _json_statement_counts(entry: dict[str, Any]) -> tuple[int, int] | None:
    included = _json_included_lines(entry)
    summary = entry.get("summary")
    if included is None or not isinstance(summary, dict):
        return None
    executed, missing = included
    covered = integer_value(summary.get("covered_lines"))
    untested = integer_value(summary.get("missing_lines"))
    total = integer_value(summary.get("num_statements"))
    # Some coverage.py versions include executed non-statements in the raw line list.
    if (
        covered is None
        or not 0 <= covered <= len(executed)
        or untested != len(missing)
        or total != covered + len(missing)
    ):
        return None
    return covered, covered + len(missing)


def parse_coverage_json(
    artifact: Artifact,
    root: str,
    *,
    collect_branches: bool = False,
    verify_lines: bool = False,
    collect_statements: bool = False,
) -> CoverageReport:
    data = _bundle.parse_json(artifact)
    files = data.get("files") if isinstance(data, dict) else None
    meta = data.get("meta") if isinstance(data, dict) else None
    if not isinstance(files, dict) or not isinstance(meta, dict):
        raise CheckError(f"{artifact.path} is not a coverage.py JSON report")
    lines: Lines = {}
    branches: dict[str, FileBranches] = {}
    checked_lines: Lines | None = {} if verify_lines and files else None
    statements: dict[str, tuple[int, int]] | None = {} if collect_statements and files else None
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
                if integer_value(number) is None or number < 1:
                    raise CheckError(f"{artifact.path}: invalid line number in {path}")
                _mark(lines, path, number, covered)
        if checked_lines is not None:
            measured = _json_checked_lines(entry)
            if measured is None or path in checked_lines:
                checked_lines = None
            else:
                checked_lines[path] = measured
        if statements is not None:
            counts = _json_statement_counts(entry)
            if counts is None or path in statements:
                statements = None
            else:
                statements[path] = counts
        if read_branches:
            file_branches = _read_file_branches(entry, path, artifact.path)
            if file_branches is None or path in branches:
                complete_branches = False
            else:
                branches[path] = file_branches
    version = meta.get("version")
    branch_coverage = meta.get("branch_coverage")
    return CoverageReport(
        lines,
        version if isinstance(version, str) else None,
        branches if complete_branches else None,
        checked_lines,
        integer_value(meta.get("format")),
        branch_coverage if isinstance(branch_coverage, bool) else None,
        statements,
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


def parse_lcov(
    artifact: Artifact, root: str, *, collect_branches: bool = False, verify_lines: bool = False
) -> CoverageReport:
    lines: Lines = {}
    current: str | None = None
    branch_records: list[str] = []
    branches: dict[str, FileBranches] = {}
    complete_branches = collect_branches
    complete_lines = verify_lines
    section_lines: dict[int, bool] = {}
    line_summary: dict[str, int] = {}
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
            if (
                verify_lines
                and current is not None
                and any(
                    tag in line_summary and line_summary[tag] != expected
                    for tag, expected in (
                        ("LF:", len(section_lines)),
                        ("LH:", sum(section_lines.values())),
                    )
                )
            ):
                complete_lines = False
            branch_records.clear()
            current = None
        elif line.startswith("SF:"):
            if current is not None or not line[3:].strip():
                complete_branches = complete_lines = False
            branch_records.clear()
            section_lines.clear()
            line_summary.clear()
            current = _path(line[3:], root)
            lines.setdefault(current, {})
        elif line.startswith("DA:"):
            fields = line[3:].split(",")
            at, hits = _int_attr(fields[0]), _int_attr(fields[1] if len(fields) > 1 else None)
            if current is None or at is None or at < 1 or hits is None:
                raise CheckError(f"{artifact.path}: line {number} is not a valid LCOV DA record")
            _mark(lines, current, at, hits > 0)
            if verify_lines:
                if at in section_lines:
                    complete_lines = False
                section_lines[at] = hits > 0
        elif verify_lines and line.startswith(("LF:", "LH:")):
            tag, count = line[:3], _int_attr(line[3:])
            if current is None or count is None or tag in line_summary:
                complete_lines = False
            else:
                line_summary[tag] = count
        elif collect_branches and line.startswith(("BRDA:", "BRF:", "BRH:")):
            if current is None:
                raise CheckError(f"{artifact.path}: line {number} has no LCOV source record")
            branch_records.append(line)
        elif not line.startswith(_LCOV_TAGS):
            raise CheckError(f"{artifact.path}: line {number} is not LCOV")
    if current is not None:
        complete_branches = complete_lines = False
    return CoverageReport(
        lines,
        None,
        branches if complete_branches and branches else None,
        lines if complete_lines and lines else None,
    )


def parse_report(
    artifact: Artifact, root: str, *, collect_branches: bool = False, verify_lines: bool = False
) -> CoverageReport:
    head = artifact.data.lstrip()[:1]
    if head == b"{":
        return parse_coverage_json(
            artifact, root, collect_branches=collect_branches, verify_lines=verify_lines
        )
    if head == b"<":
        return parse_cobertura(artifact, root)
    return parse_lcov(artifact, root, collect_branches=collect_branches, verify_lines=verify_lines)


def percent(covered: int, total: int) -> str:
    tenths = covered * 1000 // total
    return f"{tenths // 10}.{tenths % 10}%"


def merge_lines(dest: Lines, source: Lines) -> None:
    for path, lines in source.items():
        dest.setdefault(path, {})
        for number, covered in lines.items():
            _mark(dest, path, number, covered)


def run(config: dict[str, Any]) -> Result:
    patterns = _bundle.option_paths(config, "reports")
    if not patterns:
        return Result(unit="lines", detail=HINT)
    minimum = percent_setting(config, "min_line_percent")
    branch_minimum = percent_setting(config, "min_branch_percent")
    critical_minimum = percent_setting(config, "min_critical_percent")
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
        merge_lines(merged, report.lines)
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


def percent_setting(config: dict[str, Any], name: str) -> int:
    value = config.get(name, 0)
    if integer_value(value) is None or not 0 <= value <= 100:
        raise CheckError(f"setting {name} must be an integer from 0 to 100")
    return int(value)


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
