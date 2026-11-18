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
_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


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
    for item in results:
        try:
            rule = str(item["check_id"]).rsplit(".", 1)[-1]
            extra = item["extra"]
            metadata = extra.get("metadata") or {}
            path = _bundle.locate(item["path"], root) or "<outside-repository>"
            line = item["start"]["line"]
            end = item["end"]["line"]
            message = extra["message"]
            level = extra["severity"]
        except (KeyError, TypeError, AttributeError) as exc:
            raise CheckError("semgrep result has an unexpected shape") from exc
        confidence = _CONFIDENCE.get(str(metadata.get("confidence", "")).upper(), "medium")
        cwe = metadata.get("cwe")
        findings.append(
            _bundle.finding(
                rule,
                _SEVERITY.get(str(level).upper(), "medium"),
                path,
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
