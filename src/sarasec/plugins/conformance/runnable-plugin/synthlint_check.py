"""Synthetic conformance check: run the imaginary ``synthlint`` tool (plugin protocol 1)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from typing import Any

PROTOCOL = 1
MAX_FINDINGS = 1000


def fail(message: str) -> int:
    print(message, file=sys.stderr)
    return 1


def run_tool(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["synthlint", *args], capture_output=True, text=True, timeout=30, check=False
    )


def relative(path: str) -> str | None:
    if not path or os.path.isabs(path) or ".." in path.replace("\\", "/").split("/"):
        return None
    return path


def main() -> int:
    if os.environ.get("SARASEC_PROTOCOL") != str(PROTOCOL):
        return fail("unsupported plugin protocol version")
    check = os.environ.get("SARASEC_CHECK_ID", "")
    try:
        config: Any = json.loads(os.environ.get("SARASEC_CHECK_CONFIG", "{}"))
    except ValueError:
        return fail("check configuration is not valid JSON")
    paths = config.get("paths", []) if isinstance(config, dict) else []
    if not check or not isinstance(paths, list) or not all(relative(str(p)) for p in paths):
        return fail("malformed check request")

    version = run_tool(["--version"])
    parts = version.stdout.split()
    if version.returncode != 0 or len(parts) != 2 or parts[0] != "synthlint":
        return fail("cannot determine the synthlint version")
    scan = run_tool(["scan", "--json", *paths])
    if scan.returncode != 0:
        return fail(f"synthlint failed (exit {scan.returncode})")
    try:
        report = json.loads(scan.stdout)
        files = report["files"]
        raw = report["findings"]
        if not isinstance(files, int) or isinstance(files, bool) or not isinstance(raw, list):
            raise TypeError("unexpected shape")
    except (ValueError, KeyError, TypeError):
        return fail("synthlint output has an unexpected shape")

    findings: list[dict[str, Any]] = []
    for item in raw[:MAX_FINDINGS]:
        path = relative(str(item.get("path", ""))) if isinstance(item, dict) else None
        if path is None or not isinstance(item.get("line"), int):
            return fail("synthlint reported a finding outside the checkout")
        findings.append(
            {
                "rule_id": str(item.get("rule", "SYN000")),
                "category": "quality",
                "severity": "medium",
                "confidence": "high",
                "path": path,
                "message": str(item.get("message", "synthlint finding"))[:400],
                "span": {"line_start": item["line"]},
            }
        )
    detail = f"{files} files scanned" if files else "synthlint scanned no files"
    print(
        json.dumps(
            {
                "protocol": PROTOCOL,
                "check": check,
                "findings": sorted(findings, key=lambda f: (f["path"], f["span"]["line_start"])),
                "coverage": {"analyzed": files, "unit": "files", "detail": detail},
                "tool_version": parts[1],
                "scanner_versions": {"synthlint": parts[1]},
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
