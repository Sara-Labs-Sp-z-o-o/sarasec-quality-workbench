"""API contract checks: Schemathesis against an isolated synthetic API, kept inside the grant.

The declared OpenAPI file in the repository is the contract. Schemathesis generates requests from
it and reports where the API's answers break it (server errors, undocumented status codes,
responses that do not match their schema, and so on). Only an ``isolated_test`` target is
accepted, because the point is a disposable fixture with no real data.

Schemathesis is a third-party client, so it never talks to the network directly: every request
goes through the guarded proxy in ``_net``, which sends only to the listed target, only with the
allowed methods, within the request and time budgets, and drops the connection (instead of
inventing a reply) for anything else. Redirects are not followed. Requests with methods the contract
does not declare are switched off (and the proxy would refuse them in any case).

Coverage is the number of operations Schemathesis tested. Anything that stopped it from testing
an operation (budget, refused requests, errors, an operation that only answered 401/403) makes
the result incomplete with the reason; findings found so far are kept.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

import _bundle
import _net
from _bundle import CheckError, Result

SUPPORTED_MAJOR = 4
MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_HEADERS = 8
SEED = 20260101  # fixed, so the generated requests (and so the findings) are reproducible
_VERSION = re.compile(r"version\s+(\d+)\.(\d+)\.(\d+)")
_HEADER = re.compile(r"^([A-Za-z0-9-]{1,64})\s*:\s*(.{1,512})$")
_FORBIDDEN_HEADERS = frozenset(
    {"host", "content-length", "connection", "transfer-encoding", "proxy-authorization"}
)
_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}
_GAP_WARNINGS = {
    "missing_auth": "answered only 401/403, so nothing behind authentication was tested",
    "not_served": "was not served by the API",
    "base_url_mismatch": "has a base URL that does not match the contract",
    "unresolvable_reference": "has a reference the contract does not resolve",
    "rate_limited": "was rate limited",
}


def headers_from(config: dict[str, Any]) -> list[tuple[str, str]]:
    raw = config.get("headers", [])
    if not isinstance(raw, list) or not all(isinstance(h, str) for h in raw):
        raise CheckError("setting headers must be a list of 'Name: value' entries")
    if len(raw) > MAX_HEADERS:
        raise CheckError(f"setting headers allows at most {MAX_HEADERS} entries")
    out = []
    for item in raw:
        match = _HEADER.match(item)
        if match is None or match.group(1).lower() in _FORBIDDEN_HEADERS:
            raise CheckError("a header entry is malformed or not allowed")
        if any(ord(c) < 32 or ord(c) == 127 for c in match.group(2)):
            raise CheckError("a header value has control characters")
        out.append((match.group(1), match.group(2)))
    return out


def parse_report(data: bytes, schema_path: str) -> tuple[list[dict[str, Any]], int, int, list[str]]:
    """Findings, operations tested, operations selected and the reasons the run is incomplete."""
    if len(data) > MAX_REPORT_BYTES:
        raise CheckError("the Schemathesis report is larger than allowed")
    try:
        report = json.loads(data)
        operations = report["operations"]
        tested, selected = int(operations["tested"]), int(operations["selected"])
        failures = report["failures"]
        errors = report.get("errors", [])
        warnings = report.get("warnings", {})
        stop = report.get("stop_reason", "completed")
        if not isinstance(failures, list) or not isinstance(errors, list):
            raise TypeError
        if not isinstance(warnings, dict):
            raise TypeError
        errored = int(operations.get("errored", 0))
    except (ValueError, KeyError, TypeError) as exc:
        raise CheckError("the Schemathesis report has an unexpected shape") from exc
    findings: list[dict[str, Any]] = []
    for item in failures:
        try:
            code, title = str(item["code"]), str(item["title"])
            severity = _SEVERITY.get(str(item.get("severity", "")).lower(), "medium")
            targets = [str(op) for op in item["operations"]]
        except (KeyError, TypeError) as exc:
            raise CheckError("the Schemathesis report has an unexpected failure shape") from exc
        for operation in sorted(set(targets)):
            findings.append(
                _bundle.finding(
                    f"api_contract/{code}",
                    severity,
                    schema_path,
                    f"{title} on {operation}",
                    symbol=operation,
                    context=f"{code} {operation}",
                    guidance="Fix the API or the contract so they agree; run `st explain "
                    f"{code}` for the check's meaning.",
                    diagnostic=code,
                    category="api_contract",
                )
            )
    gaps: list[str] = []
    if stop != "completed":
        gaps.append(f"Schemathesis stopped early ({_bundle.clean(stop, 40)})")
    if errored or errors:
        gaps.append(f"{max(errored, len(errors))} operation(s) ended in a network or tool error")
    for name, text in _GAP_WARNINGS.items():
        listed = warnings.get(name)
        if isinstance(listed, list) and listed:
            gaps.append(f"{len(listed)} operation(s) {text}")
    return findings, tested, selected, gaps


def run(config: dict[str, Any]) -> Result:
    base_url = str(config.get("base_url") or "").strip()
    if not base_url:
        raise CheckError("base_url is not set; name the isolated synthetic API to test")
    endpoint = _net.parse_endpoint(base_url)
    if endpoint.scheme != "http":
        raise CheckError("api_contract tests an isolated http fixture; https is not supported")
    schema = _bundle.safe_relative(str(config.get("schema") or ""))
    root = Path(os.getcwd()).resolve()
    schema_file = (root / schema).resolve()
    try:
        schema_file.relative_to(root)
    except ValueError as exc:
        raise CheckError("the OpenAPI file must be inside the repository") from exc
    if not schema_file.is_file():
        raise CheckError(f"the OpenAPI file {_bundle.clean(schema, 80)} was not found")
    examples = config.get("max_examples", 10)
    if not isinstance(examples, int) or isinstance(examples, bool) or not 1 <= examples <= 100:
        raise CheckError("setting max_examples must be an integer from 1 to 100")
    unsafe = config.get("allow_unsafe_methods") is True
    headers = headers_from(config)

    probe = _bundle.run_tool(["schemathesis", "--version"], timeout=60)
    match = _VERSION.search(probe.stdout.decode("utf-8", "replace"))
    if probe.returncode != 0 or match is None:
        raise CheckError("cannot determine the schemathesis version")
    version = ".".join(match.groups())
    versions = {
        "schemathesis": version,
        "openapi-schema": _bundle.file_digest(schema_file) or "unknown",
    }
    if int(match.group(1)) != SUPPORTED_MAJOR:
        return Result(
            detail=f"schemathesis {version} is not supported (pinned to {SUPPORTED_MAJOR}.x)",
            tool_version=version,
            versions=versions,
        )

    methods = (*_net.SAFE_METHODS, *(_net.UNSAFE_METHODS if unsafe else ()))
    grant = _net.load_grant()
    guard = _net.Guard(grant, endpoint, "isolated_test", methods)
    with tempfile.TemporaryDirectory(prefix="sarasec-st-") as report_dir:
        argv = [
            "schemathesis",
            "run",
            str(schema_file),
            "--url",
            base_url,
            "--max-examples",
            str(examples),
            "--workers",
            "1",
            "--seed",
            str(SEED),
            "--no-shrink",
            "--max-redirects",
            "0",
            "--request-retries",
            "0",
            "--request-timeout",
            str(_net.REQUEST_TIMEOUT_S),
            "--generation-database",
            "none",
            "--exclude-checks",
            "unsupported_method",
            "--report",
            "json",
            "--report-dir",
            report_dir,
            "--no-color",
        ]
        for method in methods:
            argv += ["--include-method", method]
        for name, value in headers:
            argv += ["--header", f"{name}: {value}"]
        # The coverage phase would also send methods the contract does not declare (TRACE and
        # friends); that is switched off here, and the proxy would refuse them in any case.
        (Path(report_dir) / "schemathesis.toml").write_text(
            "[phases.coverage]\nunexpected-methods = []\n", encoding="utf-8"
        )
        with _net.Proxy(guard) as proxy:
            argv += ["--proxy", proxy.url]
            # Schemathesis keeps caches in its working directory; the checkout is read-only, so it
            # works in the private temporary directory instead.
            proc = _bundle.run_tool(argv, timeout=grant.max_duration_seconds + 120, cwd=report_dir)
        reports = sorted(Path(report_dir).glob("json-*.json"))
        if not reports:
            # Schemathesis exits non-zero for failures but still writes its report; no report
            # means it did not get as far as testing.
            raise CheckError(
                f"schemathesis produced no report (exit {proc.returncode}): "
                + _bundle.tail(proc.stderr + proc.stdout)
            )
        data = reports[0].read_bytes()
    findings, tested, selected, gaps = parse_report(data, schema)
    gaps = [*guard.gaps(), *gaps, *guard.notes]
    detail = f"{tested} of {selected} selected operation(s) tested; {guard.summary()}"
    if not unsafe:
        detail += "; only GET, HEAD and OPTIONS operations were selected"
    if gaps:
        return Result(
            findings,
            0,
            "operations",
            f"not fully tested: {detail}; " + "; ".join(gaps),
            tool_version=version,
            versions=versions,
        )
    if tested == 0:
        return Result(
            findings,
            0,
            "operations",
            f"Schemathesis tested no operations; {guard.summary()}",
            tool_version=version,
            versions=versions,
        )
    return Result(findings, tested, "operations", detail, tool_version=version, versions=versions)


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
