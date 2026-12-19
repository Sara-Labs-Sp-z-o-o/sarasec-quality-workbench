"""Read one complete React Doctor JSON scan from a trusted report producer."""

from __future__ import annotations

import re
import sys
from pathlib import PurePosixPath
from typing import Any

import _bundle
from _bundle import Artifact, CheckError, Result

VERSION = "0.9.23"
SCHEMA_VERSION = 3
_RULE_PART = re.compile(r"[A-Za-z0-9_@.-]+(?:/[A-Za-z0-9_.-]+)*")


def _path(raw: object) -> str:
    if (
        not isinstance(raw, str)
        or not raw
        or any(ord(char) < 32 or ord(char) == 127 for char in raw)
        or any(char in raw for char in "\\:*?[]")
        or raw.startswith(("/", "~"))
        or any(part in {"", ".", ".."} for part in raw.split("/"))
    ):
        raise CheckError("React Doctor report has an unsafe repository-relative path")
    return raw


def _count(value: object, expected: int) -> bool:
    return type(value) is int and value == expected


def _finding(raw: object, project_path: PurePosixPath) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise CheckError("React Doctor report has a malformed diagnostic")
    plugin, rule, severity = raw.get("plugin"), raw.get("rule"), raw.get("severity")
    line, end = raw.get("line"), raw.get("endLine")
    if (
        not isinstance(plugin, str)
        or not isinstance(rule, str)
        or len(plugin) + len(rule) > 127
        or not _RULE_PART.fullmatch(plugin)
        or not _RULE_PART.fullmatch(rule)
        or severity not in ("error", "warning")
        or type(line) is not int
        or not 1 <= line <= 2**31
        or (end is not None and (type(end) is not int or not line <= end <= 2**31))
    ):
        raise CheckError("React Doctor report has a malformed diagnostic")
    path = (project_path / _path(raw.get("filePath"))).as_posix()
    if len(path) > _bundle.MAX_PATH:
        raise CheckError("React Doctor diagnostic path exceeds the supported length")
    rule_id = f"{plugin}/{rule}"
    # Diagnostic messages and suggested fixes can quote application identifiers or source.
    return _bundle.finding(
        rule_id,
        "medium" if severity == "error" else "low",
        path,
        f"React Doctor reported {rule_id}.",
        line=line,
        end_line=end,
        confidence="medium",
        diagnostic=rule_id,
    )


def parse_report(artifact: Artifact, project_path: PurePosixPath) -> Result:
    report = _bundle.parse_json(artifact)
    if not isinstance(report, dict) or type(report.get("ok")) is not bool:
        raise CheckError("expected React Doctor JSON from a full scan")
    if not report["ok"] or report.get("error") is not None:
        raise CheckError("React Doctor reported a failed scan")
    if report.get("version") != VERSION or not _count(report.get("schemaVersion"), SCHEMA_VERSION):
        return Result(detail=f"expected React Doctor {VERSION} JSON schema {SCHEMA_VERSION}")
    if report.get("mode") != "full" or report.get("diff") is not None:
        return Result(detail="React Doctor report must come from a full scan")
    projects, summary = report.get("projects"), report.get("summary")
    diagnostics = report.get("diagnostics")
    skipped = report.get("skippedProjects", [])
    if not (
        isinstance(projects, list)
        and isinstance(summary, dict)
        and isinstance(diagnostics, list)
        and isinstance(skipped, list)
    ):
        raise CheckError("React Doctor report has an unexpected shape")
    if len(projects) != 1 or report.get("reactDetected") is not True:
        return Result(detail="React Doctor report must cover exactly one React project")
    project = projects[0]
    if not (
        isinstance(project, dict)
        and isinstance(report.get("directory"), str)
        and project.get("directory") == report["directory"]
        and isinstance(project.get("skippedChecks"), list)
        and type(project.get("complete")) is bool
        and isinstance(project.get("analyzedFiles"), list)
        and project.get("diagnostics") == diagnostics
        and "score" in summary
        and "score" in project
    ):
        raise CheckError("React Doctor project evidence has an unexpected shape")
    if summary["score"] is not None or project["score"] is not None:
        return Result(detail="React Doctor report must disable score lookup and telemetry")

    findings = [_finding(item, project_path) for item in diagnostics]
    files: set[str] = set()
    for raw in project["analyzedFiles"]:
        path = _path(raw)
        if path in files:
            raise CheckError("React Doctor report has duplicate analyzed files")
        files.add(path)
    counts = (
        (summary.get("totalDiagnosticCount"), len(findings)),
        (summary.get("errorCount"), sum(item["severity"] == "medium" for item in findings)),
        (summary.get("warningCount"), sum(item["severity"] == "low" for item in findings)),
        (project.get("analyzedFileCount"), len(files)),
    )
    if any(not _count(actual, expected) for actual, expected in counts):
        raise CheckError("React Doctor report has inconsistent evidence counts")
    if skipped or project["skippedChecks"] or not project["complete"]:
        return Result(findings=findings, detail="React Doctor scan is incomplete")
    if not _count(project.get("scannedFileCount"), len(files)):
        raise CheckError("React Doctor scanned and analyzed file counts do not match")
    if any(item["filePath"] not in files for item in diagnostics):
        raise CheckError("React Doctor diagnostic does not correspond to an analyzed file")
    return Result(
        findings=findings,
        analyzed=len(files),
        unit="files",
        tool_version=VERSION,
        detail=(
            f"{len(files)} files analyzed by React Doctor"
            if files
            else "React Doctor scanned no files"
        ),
    )


def run(config: dict[str, Any]) -> Result:
    reports = _bundle.option_paths(config, "reports")
    if not reports:
        return Result(detail="not configured: set reports to a React Doctor JSON report")
    if len(reports) != 1 or any(char in reports[0] for char in "*?[]"):
        raise CheckError("configure one literal repository-relative React Doctor report path")
    raw_project = config.get("project_path", ".")
    project_path = PurePosixPath(".") if raw_project == "." else PurePosixPath(_path(raw_project))
    artifacts = _bundle.find_artifacts(reports)
    if not artifacts.found:
        return Result(detail=_bundle.unreadable(reports, "React Doctor"))
    (artifact,) = artifacts.found
    result = parse_report(artifact, project_path)
    result.versions["react-doctor-report"] = artifacts.fingerprint()
    return result


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
