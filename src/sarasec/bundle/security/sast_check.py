"""security.sast: run Semgrep with SaraSec's pinned rule pack (plugin protocol 1).

Semgrep runs offline with only the rules shipped in this package (``rules/sarasec-sast.yaml``,
part of the package digest, so a changed rule is a new plugin build and a new baseline). No
registry rules are fetched, metrics are off and the version check is disabled. Each rule has a
positive and a negative synthetic fixture in the project's tests.

Coverage is the number of files Semgrep reports as scanned. A scan error of level ``error`` means
the scan cannot be trusted and is reported as an error. A warning (a syntax error, a timeout, a
partially parsed file) means some file or rule was not fully examined, so the module is
``incomplete`` with its findings kept. The
matched source lines are never copied into a finding: they can contain the very secret a rule
flags. Findings carry the rule's message, location and rule metadata instead. The supported
major version is pinned: another major version is ``incomplete``.
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import _bundle
from _bundle import CheckError, Result

SUPPORTED_MAJOR = 1
RULES = Path(__file__).resolve().parent / "rules" / "sarasec-sast.yaml"
_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
_CONFIDENCE = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
_SQL_STRING_BUILDING = "sarasec-python-sql-string-building"
_MAX_SQL_SOURCE_BYTES = 1024 * 1024
_SQL_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


def _literal_identifier_loop_calls(source: bytes) -> set[tuple[int, int, int, int]]:
    """Locate single-statement loops interpolating only fixed SQL identifiers."""
    calls = set()
    for loop in ast.walk(ast.parse(source)):
        if not isinstance(loop, ast.For) or not isinstance(loop.target, ast.Name):
            continue
        if not isinstance(loop.iter, ast.Tuple) or not loop.iter.elts or len(loop.body) != 1:
            continue
        if not all(
            isinstance(item, ast.Constant)
            and isinstance(item.value, str)
            and _SQL_IDENTIFIER.fullmatch(item.value)
            for item in loop.iter.elts
        ):
            continue
        statement = loop.body[0]
        if not isinstance(statement, ast.Expr) or not isinstance(call := statement.value, ast.Call):
            continue
        if (
            not isinstance(call.func, ast.Attribute)
            or not isinstance(call.func.value, ast.Name)
            or call.func.attr != "execute"
        ):
            continue
        if (
            len(call.args) != 1
            or call.keywords
            or not isinstance(query := call.args[0], ast.JoinedStr)
        ):
            continue
        substitutions = [node for node in query.values if isinstance(node, ast.FormattedValue)]
        if len(substitutions) != 1:
            continue
        [substitution] = substitutions
        if (
            isinstance(substitution.value, ast.Name)
            and substitution.value.id == loop.target.id
            and substitution.format_spec is None
            and substitution.conversion == -1
            and call.end_lineno is not None
            and call.end_col_offset is not None
        ):
            calls.add((call.lineno, call.col_offset + 1, call.end_lineno, call.end_col_offset + 1))
    return calls


def _fixed_identifier_calls(path: str, root: Path) -> set[tuple[int, int, int, int]]:
    try:
        source = (root / path).resolve(strict=True)
        if not source.is_relative_to(root) or not source.is_file():
            return set()
        with source.open("rb") as stream:
            content = stream.read(_MAX_SQL_SOURCE_BYTES + 1)
        if len(content) <= _MAX_SQL_SOURCE_BYTES:
            return _literal_identifier_loop_calls(content)
    except (OSError, RuntimeError, SyntaxError, UnicodeError, ValueError):
        pass
    return set()


def parse_report(stdout: bytes, root: str) -> tuple[list[dict[str, Any]], int, list[str]]:
    """Return findings, files scanned and the kinds of warning that left analysis incomplete."""
    try:
        data = json.loads(stdout.decode("utf-8"))
        results, errors = data["results"], data["errors"]
        scanned = data["paths"]["scanned"]
    except (UnicodeDecodeError, ValueError, KeyError, TypeError, RecursionError) as exc:
        raise CheckError("semgrep output has an unexpected shape") from exc
    if not all(isinstance(x, list) for x in (results, errors, scanned)):
        raise CheckError("semgrep output has an unexpected shape")
    warnings: list[str] = []
    for error in errors:
        if isinstance(error, dict) and error.get("level") == "warn":
            kind = error.get("type")
            kind = kind[0] if isinstance(kind, list) and kind else kind
            warnings.append(_bundle.clean(kind if isinstance(kind, str) else "warning", 40))
        else:
            kind = error.get("type", "error") if isinstance(error, dict) else "error"
            raise CheckError(f"semgrep reported a scan error: {_bundle.clean(kind, 80)}")
    findings: list[dict[str, Any]] = []
    fixed_calls: dict[str, set[tuple[int, int, int, int]]] = {}
    for item in results:
        try:
            rule = str(item["check_id"]).rsplit(".", 1)[-1]
            extra = item["extra"]
            metadata = extra.get("metadata") or {}
            reported_path = item["path"]
            path = _bundle.locate(reported_path, root)
            line = item["start"]["line"]
            end = item["end"]["line"]
            message = extra["message"]
            level = extra["severity"]
        except (KeyError, TypeError, AttributeError) as exc:
            raise CheckError("semgrep result has an unexpected shape") from exc
        if rule == _SQL_STRING_BUILDING and path is not None:
            if reported_path not in fixed_calls:
                fixed_calls[reported_path] = _fixed_identifier_calls(
                    reported_path, Path(root).resolve()
                )
            position = (line, item["start"].get("col"), end, item["end"].get("col"))
            if (
                all(type(part) is int for part in position)
                and position in fixed_calls[reported_path]
            ):
                continue
        confidence = _CONFIDENCE.get(str(metadata.get("confidence", "")).upper(), "medium")
        cwe = metadata.get("cwe")
        findings.append(
            _bundle.finding(
                rule,
                _SEVERITY.get(str(level).upper(), "medium"),
                path or "<outside-repository>",
                message,
                line=line if isinstance(line, int) else None,
                end_line=end if isinstance(end, int) else None,
                confidence=confidence,
                diagnostic=cwe if isinstance(cwe, str) else None,
            )
        )
    return findings, len(scanned), warnings


def run(config: dict[str, Any]) -> Result:
    # With the network denied, Semgrep's version check and metrics hang until the timeout instead of
    # failing fast, even for `--version`. The environment switches stop them before they start.
    os.environ["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    os.environ["SEMGREP_SEND_METRICS"] = "off"
    # Eio's Linux backend requires io_uring, which the sandbox denies to prevent
    # bypassing the Unix-socket filter. Its portable POSIX backend needs no grant.
    os.environ["EIO_BACKEND"] = "posix"
    paths = [_bundle.safe_relative(p) for p in _bundle.option_paths(config, "paths")] or ["."]
    if not RULES.is_file():
        raise CheckError("the SaraSec rule pack is missing from the plugin package")
    probe = _bundle.run_tool(["semgrep", "--version"], timeout=60)
    match = _VERSION.match(probe.stdout.decode("utf-8", "replace").strip())
    if probe.returncode != 0 or match is None:
        raise CheckError("cannot determine the semgrep version")
    version = ".".join(match.groups())
    versions = {"semgrep": version, "sarasec-sast-rules": _bundle.file_digest(RULES) or "unknown"}
    if int(match.group(1)) != SUPPORTED_MAJOR:
        return Result(
            detail=f"semgrep {version} is not supported (pinned to {SUPPORTED_MAJOR}.x)",
            tool_version=version,
            versions=versions,
        )
    proc = _bundle.run_tool(
        [
            "semgrep",
            "scan",
            "--config",
            str(RULES),
            "--json",
            "--metrics=off",
            "--disable-version-check",
            "--quiet",
            *paths,
        ]
    )
    if proc.returncode != 0:
        raise CheckError(f"semgrep failed (exit {proc.returncode}): " + _bundle.tail(proc.stderr))
    findings, scanned, warnings = parse_report(proc.stdout, os.getcwd())
    if warnings:
        kinds = ", ".join(sorted(set(warnings))[:3])
        return Result(  # no coverage claimed: part of the scan was not fully examined
            findings=findings,
            detail=f"{len(warnings)} scan warning(s) ({kinds}) left some files or rules not fully "
            "examined",
            tool_version=version,
            versions=versions,
        )
    parts = [f"{scanned} files scanned with the SaraSec rule pack"]
    return Result(
        findings=findings,
        analyzed=scanned,
        unit="files",
        detail="; ".join(parts) if scanned else "semgrep scanned no files",
        tool_version=version,
        versions=versions,
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
