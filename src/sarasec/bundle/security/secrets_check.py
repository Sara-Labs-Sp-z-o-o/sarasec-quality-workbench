"""security.secrets: scan the checkout for credentials with TruffleHog (plugin protocol 1).

TruffleHog runs offline (``--no-verification``, ``--no-update``): the host denies the network, so
a detected credential is reported as *unverified*, never as proven live. A secret's value is
never kept: TruffleHog prints it in its ``Raw``, ``RawV2``, ``Redacted`` and ``SecretParts``
fields, and this check reads only the detector name and the file and line it was found at. The
message names the detector, so a finding can be located and rotated without the report ever
becoming a second copy of the secret.

Coverage is the number of chunks TruffleHog says it scanned (its own ``finished scanning`` log
line). A run that scanned nothing, or whose log has no such line, is not a pass. The supported
major version is pinned: another major version is reported as ``incomplete`` rather than parsed
with assumptions about its output.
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

SUPPORTED_MAJOR = 3
_VERSION = re.compile(r"trufflehog\s+v?(\d+)\.(\d+)\.(\d+)\b")


def tool_version(stdout: bytes, stderr: bytes) -> tuple[int, str] | None:
    """The major and full version; TruffleHog prints ``--version`` on stderr in some builds."""
    text = (stdout + b"\n" + stderr).decode("utf-8", "replace")
    match = _VERSION.search(text)
    return (int(match.group(1)), ".".join(match.groups())) if match else None


def parse_findings(stdout: bytes, root: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for number, raw in enumerate(stdout.decode("utf-8", "replace").splitlines(), 1):
        if not raw.strip():
            continue
        try:
            item = json.loads(raw)
            detector = item["DetectorName"]
            verified = item.get("Verified", False)
            located = item["SourceMetadata"]["Data"]["Filesystem"]
            file, line = located["file"], located.get("line")
        except (ValueError, KeyError, TypeError, RecursionError) as exc:
            raise CheckError(f"trufflehog output line {number} has an unexpected shape") from exc
        if (
            not isinstance(detector, str)
            or not isinstance(file, str)
            or not isinstance(verified, bool)
        ):
            raise CheckError(f"trufflehog output line {number} has an unexpected shape")
        findings.append(
            _bundle.finding(
                detector,
                "critical" if verified else "high",
                _bundle.locate(file, root) or "<outside-repository>",
                f"Possible {_bundle.clean(detector, 64)} credential in this file"
                + (" (verified live)" if verified else " (unverified)"),
                line=line if isinstance(line, int) and not isinstance(line, bool) else None,
                confidence="high" if verified else "medium",
                guidance="Rotate the credential, then remove it from the file and from history.",
            )
        )
    return findings


def scanned_chunks(stderr: bytes) -> int | None:
    """Chunks scanned, from TruffleHog's own ``finished scanning`` log line."""
    for raw in stderr.decode("utf-8", "replace").splitlines():
        if "finished scanning" not in raw:
            continue
        try:
            chunks = json.loads(raw).get("chunks")
        except (ValueError, AttributeError, RecursionError):
            continue
        if isinstance(chunks, int) and not isinstance(chunks, bool) and chunks >= 0:
            return chunks
    return None


def run(config: dict[str, Any]) -> Result:
    paths = [_bundle.safe_relative(p) for p in _bundle.option_paths(config, "paths")] or ["."]
    staged_tool = os.environ.get("SARASEC_WINDOWS_TRUFFLEHOG")
    if staged_tool and any(not Path(path).exists() for path in paths):
        return Result(detail="a requested scan path is missing from the staged Windows checkout")
    trufflehog = staged_tool or "trufflehog"
    probe = _bundle.run_tool([trufflehog, "--version"], timeout=30)
    found = tool_version(probe.stdout, probe.stderr)
    if found is None:
        raise CheckError("cannot determine the trufflehog version")
    major, version = found
    versions = {"trufflehog": version}
    if major != SUPPORTED_MAJOR:
        return Result(
            detail=f"trufflehog {version} is not supported (pinned to {SUPPORTED_MAJOR}.x)",
            tool_version=version,
            versions=versions,
        )
    # TruffleHog's update supervisor re-launches the executable even with updates off.
    # AppContainer cannot resolve the executable through the host-only staging ancestors.
    startup = ["--local-dev"] if staged_tool else []
    proc = _bundle.run_tool(
        [trufflehog, "filesystem", "--json", "--no-verification", "--no-update", *startup, *paths]
    )
    if proc.returncode != 0:
        raise CheckError(
            f"trufflehog failed (exit {proc.returncode}): " + _bundle.tail(proc.stderr)
        )
    findings = parse_findings(proc.stdout, os.getcwd())
    chunks = scanned_chunks(proc.stderr)
    if chunks is None:
        raise CheckError("trufflehog did not report what it scanned")
    detail = (
        f"{chunks} chunks scanned, unverified (offline)" if chunks else "trufflehog scanned nothing"
    )
    return Result(
        findings=findings,
        analyzed=chunks,
        unit="chunks",
        detail=detail,
        tool_version=version,
        versions=versions,
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
