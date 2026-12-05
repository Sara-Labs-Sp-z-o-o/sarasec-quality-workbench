"""quality.eslint: ingest an ESLint JSON report (plugin protocol 1).

Only ESLint's own ``--format json`` report is accepted. TypeScript compiler output, Ruff output
and anything else is refused, so a type check can never stand in for a lint run. The coverage is
the number of files ESLint reports as linted (a clean file still has an entry); files it skipped
because of an ignore pattern are not counted. With no report configured the check reports
"not configured" rather than passing. Running ESLint directly is not implemented: it would
execute the target's own toolchain.
"""

from __future__ import annotations

import os
import sys
from typing import Any

import _bundle
from _bundle import Artifact, CheckError, Result

HINT = (
    "not configured: set reports to an ESLint JSON report (eslint --format json); "
    "tsc output is not ESLint output"
)


def _count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def is_eslint_result(item: object) -> bool:
    return (
        isinstance(item, dict)
        and isinstance(item.get("filePath"), str)
        and isinstance(item.get("messages"), list)
        and _count(item.get("errorCount"))
        and _count(item.get("warningCount"))
    )


def _ignored(messages: list[Any]) -> bool:
    return (
        len(messages) == 1
        and isinstance(messages[0], dict)
        and messages[0].get("ruleId") is None
        and str(messages[0].get("message", "")).startswith("File ignored")
    )


def parse_report(artifact: Artifact, root: str) -> tuple[list[dict[str, Any]], set[str]]:
    """Return findings and the files that were actually linted."""
    data = _bundle.parse_json(artifact)
    if not isinstance(data, list) or not all(is_eslint_result(item) for item in data):
        raise CheckError(f"{artifact.path} is not an ESLint JSON report (eslint --format json)")
    findings: list[dict[str, Any]] = []
    linted: set[str] = set()
    for result in data:
        messages = result["messages"]
        path = _bundle.locate(result["filePath"], root) or artifact.path
        errors = sum(1 for m in messages if isinstance(m, dict) and m.get("severity") == 2)
        warnings = sum(1 for m in messages if isinstance(m, dict) and m.get("severity") == 1)
        if (errors, warnings) != (result["errorCount"], result["warningCount"]):
            raise CheckError(
                f"{artifact.path}: {_bundle.clean(path, 80)} declares {result['errorCount']} "
                f"error(s) and {result['warningCount']} warning(s) but lists {errors} and "
                f"{warnings}; the report is incomplete or contradictory"
            )
        if _ignored(messages):
            continue
        linted.add(path)
        for message in messages:
            if not isinstance(message, dict) or not isinstance(message.get("message"), str):
                raise CheckError(f"{artifact.path}: an ESLint message has an unexpected shape")
            fatal = message.get("fatal") is True
            rule = message.get("ruleId")
            rule_id = rule if isinstance(rule, str) else "eslint-fatal" if fatal else "eslint-error"
            level = message.get("severity")
            if level not in (1, 2):
                raise CheckError(f"{artifact.path}: an ESLint message has no valid severity")
            line, end = message.get("line"), message.get("endLine")
            findings.append(
                _bundle.finding(
                    rule_id,
                    "high" if fatal else "medium" if level == 2 else "low",
                    path,
                    message["message"],
                    line=line if isinstance(line, int) else None,
                    end_line=end if isinstance(end, int) else None,
                    diagnostic=rule if isinstance(rule, str) else None,
                )
            )
    return findings, linted


def run(config: dict[str, Any]) -> Result:
    patterns = _bundle.option_paths(config, "reports")
    if not patterns:
        return Result(detail=HINT)
    root = os.getcwd()
    artifacts = _bundle.find_artifacts(patterns)
    findings: list[dict[str, Any]] = []
    linted: set[str] = set()
    for artifact in artifacts.found:
        found, files = parse_report(artifact, root)
        findings += found
        linted |= files
    versions = {"eslint-reports": artifacts.fingerprint()} if artifacts.found else {}
    if artifacts.missing:
        return Result(
            findings=findings,
            detail=_bundle.unreadable(artifacts.missing, "ESLint"),
            versions=versions,
        )
    return Result(
        findings=findings,
        analyzed=len(linted),
        unit="files",
        detail=f"{len(linted)} files linted in {len(artifacts.found)} report(s)"
        if linted
        else "the report lists no linted files",
        versions=versions,
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
