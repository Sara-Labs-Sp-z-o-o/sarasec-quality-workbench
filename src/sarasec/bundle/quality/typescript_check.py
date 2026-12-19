"""quality.typescript: ingest a TypeScript compiler report (plugin protocol 1).

The report is the output of ``tsc --noEmit --pretty false --listFiles`` that the target's own CI
produced. It is not ESLint and is never accepted as ESLint output: this check reads compiler
diagnostics only, and ``quality.eslint`` reads ESLint's JSON format only.

Compiler diagnostics alone cannot prove that anything was compiled (a clean run prints nothing),
so the coverage is the number of project source files that ``--listFiles`` printed. A report
without that listing still yields its diagnostics as findings, but analyzes nothing, so the
module cannot be green. Running ``tsc`` directly is not implemented: it would execute the
target's own toolchain.
"""

from __future__ import annotations

import os
import re
import sys
from typing import Any

import _bundle
from _bundle import Artifact, CheckError, Result

_DIAGNOSTIC = re.compile(
    r"^(?P<file>.+?)\((?P<line>\d+),(?P<col>\d+)\): (?P<level>error|warning) "
    r"(?P<code>TS\d+): (?P<msg>.*)$"
)
_GLOBAL = re.compile(r"^(?P<level>error|warning) (?P<code>TS\d+): (?P<msg>.*)$")
_VERSION = re.compile(r"^Version (\d+\.\d+\.\d+[0-9A-Za-z.+-]*)$")
_SOURCE = re.compile(r"\.(?:ts|tsx|mts|cts)$")
HINT = (
    "not configured: set reports to tsc output "
    "(tsc --noEmit --pretty false --listFiles); ESLint output is a separate check"
)


def _listing_path(line: str) -> str | None:
    """Accept an unambiguous listFiles entry, never arbitrary prose with a file suffix."""
    path = line.replace("\\", "/")
    if not (_SOURCE.search(path) or path.endswith(".json")):
        return None
    # Spaces are valid within paths. A relative first component containing
    # whitespace is indistinguishable from a message such as "Could not read ...".
    # Such paths must be explicitly anchored (e.g. "./My Project/data.json").
    first = path.partition("/")[0]
    if any(c.isspace() for c in first):
        return None
    body = path[2:] if re.match(r"^[A-Za-z]:/", path) else path
    if re.search(r'[:<>"|?*\x00-\x1f\x7f]', body):
        return None
    return path


def severity(level: str, code: str) -> str:
    """TS1xxx diagnostics are syntax errors; other errors are type errors."""
    if level == "warning":
        return "low"
    return "high" if re.fullmatch(r"TS1\d{3}", code) else "medium"


def parse_report(
    artifact: Artifact, root: str
) -> tuple[list[dict[str, Any]], set[str], str | None]:
    """Return findings, the project source files listed, and the compiler version if printed."""
    findings: list[dict[str, Any]] = []
    listed: set[str] = set()
    version: str | None = None
    previous_was_diagnostic = False
    text = artifact.data.decode("utf-8", "replace")
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("> "):  # blank, or an npm script echo
            continue
        if (m := _DIAGNOSTIC.match(line)) is not None:
            path = _bundle.locate(m.group("file"), root) or artifact.path
            findings.append(
                _bundle.finding(
                    m.group("code"),
                    severity(m.group("level"), m.group("code")),
                    path,
                    m.group("msg"),
                    line=int(m.group("line")),
                    diagnostic=f"{artifact.path}:{number}",
                )
            )
            previous_was_diagnostic = True
        elif (m := _GLOBAL.match(line)) is not None:
            findings.append(
                _bundle.finding(
                    m.group("code"),
                    severity(m.group("level"), m.group("code")),
                    artifact.path,
                    m.group("msg"),
                    diagnostic=f"{artifact.path}:{number}",
                )
            )
            previous_was_diagnostic = True
        elif line[0].isspace() and previous_was_diagnostic:
            continue  # elaboration of the previous diagnostic
        elif (m := _VERSION.match(line)) is not None:
            version = m.group(1)
        elif (path := _listing_path(line)) is not None:
            previous_was_diagnostic = False
            # resolveJsonModule lists data imports. They are not TS coverage.
            if _SOURCE.search(path) and "node_modules" not in path.split("/"):
                listed.add(path)
        else:
            raise CheckError(f"{artifact.path}: line {number} is not tsc --pretty false output")
    return findings, listed, version


def run(config: dict[str, Any]) -> Result:
    patterns = _bundle.option_paths(config, "reports")
    if not patterns:
        return Result(detail=HINT)
    root = os.getcwd()
    artifacts = _bundle.find_artifacts(patterns)
    findings: list[dict[str, Any]] = []
    listed: set[str] = set()
    version: str | None = None
    for artifact in artifacts.found:
        found, files, seen = parse_report(artifact, root)
        findings += found
        listed |= files
        version = version or seen
    versions = {"tsc-reports": artifacts.fingerprint()} if artifacts.found else {}
    if artifacts.missing:
        return Result(
            findings=findings,
            detail=_bundle.unreadable(artifacts.missing, "tsc"),
            tool_version=version,
            versions=versions,
        )
    if not listed:
        return Result(
            findings=findings,
            detail=f"{len(artifacts.found)} report(s) have no --listFiles output, so no "
            "compilation is proven",
            tool_version=version,
            versions=versions,
        )
    return Result(
        findings=findings,
        analyzed=len(listed),
        unit="files",
        detail=f"{len(listed)} source files listed in {len(artifacts.found)} report(s)",
        tool_version=version,
        versions=versions,
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
