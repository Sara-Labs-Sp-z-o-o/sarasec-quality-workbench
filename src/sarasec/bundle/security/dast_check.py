"""Two low-impact, immutable HTTP templates, run by a pinned Nuclei binary.

The scanner sees a local authenticated HTTP proxy. Its guard reconstructs the actual
HTTP(S) request through the host broker, so HTTPS keeps host TLS verification and budgets.
Only the two declared GET paths are allowed, with no request bodies or redirects.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import _bundle
import _net
from _bundle import CheckError, Result

VERSION = "3.11.1"
MAX_REPORT_BYTES = 256 * 1024
_VERSION = re.compile(r"Nuclei Engine Version:\s*v?(\d+\.\d+\.\d+)")
_ERROR = re.compile(r"\[(?:ERR|ERRO|FTL|FATAL)\]")


@dataclass(frozen=True)
class Template:
    id: str
    path: str
    severity: str
    message: str
    guidance: str


TEMPLATES = (
    Template(
        "sarasec-exposed-git-head",
        "/.git/HEAD",
        "high",
        "the endpoint serves a Git HEAD reference",
        "Deny access to .git and other repository metadata at the web server.",
    ),
    Template(
        "sarasec-directory-listing",
        "/",
        "medium",
        "the endpoint serves a directory index",
        "Disable directory listing and explicitly serve the intended public files.",
    ),
)


class CuratedGuard(_net.Guard):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.statuses: dict[str, int] = {}

    def exchange(self, method: str, path: str, headers: Any, body: bytes = b"") -> _net.Reply:
        reply = super().exchange(method, path, headers, body)
        self.statuses[path] = reply.status
        return reply


def _target_key(value: Any) -> tuple[str, str, int, str]:
    if not isinstance(value, str):
        raise ValueError("invalid finding URL")
    parts = urlsplit(value)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        raise ValueError("invalid finding URL")
    return (
        parts.scheme,
        parts.hostname,
        parts.port or (443 if parts.scheme == "https" else 80),
        parts.path or "/",
    )


def parse_report(data: bytes, template: Template, expected: str) -> list[dict[str, Any]]:
    if len(data) > MAX_REPORT_BYTES:
        raise CheckError("the Nuclei report is larger than allowed")
    findings = []
    for line in data.splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
            if (
                not isinstance(item, dict)
                or item.get("template-id") != template.id
                or item.get("type") != "http"
                or _target_key(item.get("matched-at")) != _target_key(expected)
                or item.get("matcher-status", True) is not True
            ):
                raise ValueError
        except (ValueError, TypeError) as exc:
            raise CheckError("Nuclei returned a malformed or out-of-scope finding") from exc
        if findings:
            raise CheckError("Nuclei returned duplicate findings for a single-request template")
        # A stable scenario reference; URLs, response bodies, extracted values and tool
        # diagnostics are deliberately excluded from findings and stored reports.
        findings.append(
            _bundle.finding(
                f"dast/{template.id}",
                template.severity,
                "scenarios/dast",
                template.message,
                symbol=template.id,
                context=template.id,
                guidance=template.guidance,
                category="dast",
            )
        )
    return findings


def run(config: dict[str, Any]) -> Result:
    base = str(config.get("base_url") or "").strip().rstrip("/")
    endpoint = _net.parse_endpoint(base)
    environment = str(config.get("environment") or "isolated_test")
    grant = _net.load_grant()
    paths = frozenset(t.path for t in TEMPLATES)
    guard = CuratedGuard(grant, endpoint, environment, ("GET",), paths=paths)
    probe = _bundle.run_tool(["nuclei", "-version"], timeout=30)
    match = _VERSION.search((probe.stdout + probe.stderr).decode("utf-8", "replace"))
    if probe.returncode != 0 or match is None:
        raise CheckError("cannot determine the Nuclei version")
    version = match.group(1)
    if version != VERSION:
        return Result(
            detail=f"nuclei {version} is unsupported; install {VERSION}", tool_version=version
        )
    versions = {"nuclei": version}
    findings: list[dict[str, Any]] = []
    gaps: list[str] = []
    # Explicit port: the local proxy receives HTTP, but Guard uses the original scheme
    # and verified host TLS for the upstream. The scanner never owns a TLS tunnel.
    target = f"http://{endpoint.host}:{endpoint.port}{endpoint.prefix}"
    with tempfile.TemporaryDirectory(prefix="sarasec-nuclei-") as work:
        # An isolated empty home prevents user profiles/credentials and the default
        # template catalog from influencing the fixed scan. No catalog is downloaded.
        env = dict(os.environ)
        catalog = Path(work) / "nuclei-templates"
        config_dir = Path(work) / "config"
        catalog.mkdir()
        config_dir.mkdir()
        (config_dir / ".nuclei-ignore").write_text("{}\n", encoding="utf-8")
        (config_dir / ".templates-config.json").write_text(
            json.dumps({"nuclei-templates-directory": str(catalog)}), encoding="utf-8"
        )
        env.update(HOME=work, NUCLEI_CONFIG_DIR=str(config_dir), NUCLEI_TEMPLATES_DIR=str(catalog))
        config_file = Path(work) / "nuclei.yaml"
        config_file.write_text("{}\n", encoding="utf-8")
        for template in TEMPLATES:
            file = Path(__file__).parent / "nuclei" / f"{template.id}.yaml"
            versions[template.id] = _bundle.file_digest(file) or "unknown"
            with _net.Proxy(guard, http_bridge=True) as proxy:
                argv = [
                    "nuclei",
                    "-u",
                    target,
                    "-t",
                    str(file),
                    "-config",
                    str(config_file),
                    "-proxy",
                    proxy.url,
                    "-proxy-internal",
                    "-duc",
                    "-ni",
                    "-nh",
                    "-dr",
                    "-jsonl",
                    "-omit-raw",
                    "-omit-template",
                    "-no-color",
                    "-retries",
                    "0",
                    "-timeout",
                    "10",
                    "-rate-limit",
                    "1",
                    "-concurrency",
                    "1",
                    "-bulk-size",
                    "1",
                    "-disable-clustering",
                ]
                try:
                    proc = _bundle.run_tool(
                        argv, timeout=grant.max_duration_seconds + 30, cwd=work, env=env
                    )
                except (_bundle.ToolTimeout, _bundle.ToolOverflow):
                    gaps.append(f"{template.id} exceeded a time or output limit")
                    break
            if proc.returncode != 0 or _ERROR.search(proc.stderr.decode("utf-8", "replace")):
                gaps.append(f"{template.id} did not complete (exit {proc.returncode})")
                continue
            found = parse_report(proc.stdout, template, target + template.path)
            if guard.completed.get(template.path) != 1:
                gaps.append(f"{template.id} did not exchange exactly one in-scope request")
                continue
            if guard.statuses.get(template.path, 500) >= 500 or guard.statuses.get(
                template.path
            ) in (
                301,
                302,
                303,
                307,
                308,
                429,
            ):
                gaps.append(f"{template.id} was redirected, rate limited or failed at the server")
                continue
            findings.extend(found)
    gaps.extend([*guard.gaps(), *guard.notes])
    detail = (
        f"{len(guard.completed)} of {len(TEMPLATES)} curated requests completed; {guard.summary()}"
    )
    return Result(
        findings,
        0 if gaps else len(TEMPLATES),
        "templates",
        detail + ("; " + "; ".join(gaps) if gaps else ""),
        tool_version=version,
        versions=versions,
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
