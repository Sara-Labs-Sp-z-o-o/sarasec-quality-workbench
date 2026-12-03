"""quality.ruff: run Ruff with the target's own configuration (plugin protocol 1).

Ruff runs from the host's PATH, so the target needs no second linter installation, and it reads
the target's ``pyproject.toml`` or ``ruff.toml`` as written. No rule selection is added or
overridden. Rule codes are reported exactly as Ruff prints them, and the files Ruff would check
(``--show-files``) are the coverage: a run that checked nothing is not a pass. Ruff's cache is
disabled, and fixes are explicitly disabled even when enabled in the target configuration.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any

import _bundle
from _bundle import CheckError, Result

_CONFIG_FILES = (".ruff.toml", "ruff.toml", "pyproject.toml")
_SERIOUS = ("F", "B", "S", "PLE", "E9")


def severity(code: str | None) -> str:
    """Ruff has no severities. Syntax errors and bug-finding families rank above style."""
    if code is None:
        return "high"
    return "medium" if code.startswith(_SERIOUS) else "low"


def config_note(root: Path) -> str | None:
    """Name and digest of the configuration Ruff reads, so a changed ruleset is visible."""
    for name in _CONFIG_FILES:
        path = root / name
        if not path.is_file():
            continue
        if name == "pyproject.toml" and "[tool.ruff" not in path.read_text("utf-8", "replace"):
            continue
        digest = _bundle.file_digest(path)
        return f"config {name} {digest}" if digest else None
    return None


def parse_findings(stdout: bytes, root: str) -> list[dict[str, Any]]:
    import json

    try:
        raw = json.loads(stdout.decode("utf-8") or "[]")
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CheckError("ruff output is not valid JSON") from exc
    if not isinstance(raw, list):
        raise CheckError("ruff output is not a JSON array")
    findings: list[dict[str, Any]] = []
    for item in raw:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("message"), str)
            or not isinstance(item.get("filename"), str)
            or not isinstance(item.get("code", ""), str | None)
        ):
            raise CheckError("ruff output has an unexpected shape")
        location = item.get("location")
        end = item.get("end_location")
        row = location.get("row") if isinstance(location, dict) else None
        end_row = end.get("row") if isinstance(end, dict) else None
        code = item.get("code")
        fix = item.get("fix")
        guidance = fix.get("message") if isinstance(fix, dict) else None
        path = _bundle.locate(item["filename"], root) or "<outside-repository>"
        findings.append(
            _bundle.finding(
                code or "syntax-error",
                severity(code),
                path,
                item["message"],
                line=row if isinstance(row, int) else None,
                end_line=end_row if isinstance(end_row, int) else None,
                guidance=guidance if isinstance(guidance, str) else None,
                diagnostic=code,
            )
        )
    return findings


def run(config: dict[str, Any]) -> Result:
    paths = [_bundle.safe_relative(p) for p in _bundle.option_paths(config, "paths")]
    root = os.getcwd()
    ruff = os.environ.get("SARASEC_WINDOWS_RUFF", "ruff")
    version = _bundle.run_tool([ruff, "--version"], timeout=30)
    match = re.match(r"ruff (\S+)", version.stdout.decode("utf-8", "replace"))
    if version.returncode != 0 or match is None:
        raise CheckError("cannot determine the ruff version")

    base = [ruff, "check", "--no-cache", "--no-fix", "--no-fix-only"]
    tail = ["--", *paths]
    listing = _bundle.run_tool([*base, "--show-files", *tail])
    if listing.returncode != 0:
        raise CheckError(
            f"ruff could not list files (exit {listing.returncode}): "
            + _bundle.tail(listing.stderr)
        )
    files = [line for line in listing.stdout.decode("utf-8", "replace").splitlines() if line]

    proc = _bundle.run_tool([*base, "--output-format", "json", "--exit-zero", *tail])
    if proc.returncode != 0:
        raise CheckError(f"ruff failed (exit {proc.returncode}): " + _bundle.tail(proc.stderr))

    parts = [f"{len(files)} files checked"]
    note = config_note(Path(root))
    if note:
        parts.append(note)
    if not files:
        parts = ["ruff found no Python files to check"]
    return Result(
        findings=parse_findings(proc.stdout, root),
        analyzed=len(files),
        unit="files",
        detail="; ".join(parts),
        tool_version=match.group(1),
        versions={"ruff": match.group(1)},
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
