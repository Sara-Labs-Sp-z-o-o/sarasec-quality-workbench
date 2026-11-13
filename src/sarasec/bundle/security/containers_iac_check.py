"""security.containers_iac: Dockerfile and infrastructure-as-code misconfigurations via Trivy.

Runs ``trivy config`` offline over the checkout (plugin protocol 1). Trivy's embedded checks are
used and nothing is fetched: ``--skip-check-update`` keeps it from downloading the check bundle, and
the target's own ``trivy.yaml`` and ``.trivyignore`` are not read, so a target cannot change what is
checked or hide a result from the baseline; a suppression belongs in a SaraSec waiver, where it is
visible and expires.

Only what Trivy actually examined is claimed. Each result with a config class is one examined file
(or, for Terraform, one module directory), counted under the type Trivy reported, so a target with
no Terraform never has Terraform coverage. No config file of any kind is ``incomplete``: nothing
was verified. Images are not scanned (that needs a registry and the network).

The matched source lines Trivy includes in its report are never copied into a finding: a
Dockerfile ``ENV`` line can hold the very secret a rule flags. A finding carries the rule's
message, the file and line, and Trivy's resolution text.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from collections import Counter
from typing import Any

import _bundle
from _bundle import CheckError, Result

SUPPORTED_MAJOR = 0
SCHEMA_VERSION = 2
_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
_VERSION = re.compile(r"Version:\s*(\d+)\.(\d+)\.(\d+)")


def parse_report(stdout: bytes, root: str) -> tuple[list[dict[str, Any]], Counter[str]]:
    """Return findings and the count of examined config targets by the type Trivy reported."""
    try:
        data = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CheckError("trivy output is not valid JSON") from exc
    if not isinstance(data, dict) or data.get("SchemaVersion") != SCHEMA_VERSION:
        raise CheckError(f"trivy output is not report schema version {SCHEMA_VERSION}")
    results = data.get("Results")
    if results is None:
        return [], Counter()  # a scan that found no config file has no Results key at all
    if not isinstance(results, list):
        raise CheckError("trivy output has an unexpected shape")
    findings: list[dict[str, Any]] = []
    examined: Counter[str] = Counter()
    for result in results:
        if not isinstance(result, dict) or result.get("Class") != "config":
            raise CheckError("trivy reported a result that is not a configuration scan")
        target, kind = result.get("Target"), result.get("Type")
        if not isinstance(target, str) or not isinstance(kind, str) or not target:
            raise CheckError("trivy result has an unexpected shape")
        path = _bundle.locate(target, root) or "<outside-repository>"
        examined[_bundle.clean(kind, 40)] += 1
        misconfigurations = result.get("Misconfigurations")
        if misconfigurations is None:
            continue
        if not isinstance(misconfigurations, list):
            raise CheckError("trivy result has an unexpected shape")
        for item in misconfigurations:
            try:
                rule, message, level = item["ID"], item["Message"], item["Severity"]
                status = item.get("Status", "FAIL")
                cause = item.get("CauseMetadata") or {}
                start, end = cause.get("StartLine"), cause.get("EndLine")
            except (KeyError, TypeError, AttributeError) as exc:
                raise CheckError("trivy misconfiguration has an unexpected shape") from exc
            if status != "FAIL":
                continue  # a passed or excepted check is not a finding
            if not isinstance(rule, str) or not isinstance(message, str):
                raise CheckError("trivy misconfiguration has an unexpected shape")
            resolution = item.get("Resolution")
            findings.append(
                _bundle.finding(
                    rule,
                    _SEVERITY.get(str(level).upper(), "medium"),
                    path,
                    message or str(item.get("Title", "")),
                    line=start if isinstance(start, int) else None,
                    end_line=end if isinstance(end, int) else None,
                    guidance=resolution if isinstance(resolution, str) else None,
                    diagnostic=item["AVDID"] if isinstance(item.get("AVDID"), str) else None,
                )
            )
    return findings, examined


def run(config: dict[str, Any]) -> Result:
    paths = [_bundle.safe_relative(p) for p in _bundle.option_paths(config, "paths")] or ["."]
    probe = _bundle.run_tool(["trivy", "--version"], timeout=60)
    match = _VERSION.search(probe.stdout.decode("utf-8", "replace"))
    if probe.returncode != 0 or match is None:
        raise CheckError("cannot determine the trivy version")
    version = ".".join(match.groups())
    versions = {"trivy": version}
    if int(match.group(1)) != SUPPORTED_MAJOR:
        return Result(
            detail=f"trivy {version} is not supported (pinned to {SUPPORTED_MAJOR}.x)",
            tool_version=version,
            versions=versions,
        )
    skip = ",".join(f"**/{name}" for name in sorted(_bundle.SKIP_DIRS))
    with tempfile.TemporaryDirectory(prefix="trivy-", dir=_workspace()) as cache:
        proc = _bundle.run_tool(
            [
                "trivy",
                "config",
                "--format",
                "json",
                "--quiet",
                "--skip-check-update",
                "--disable-telemetry",
                "--config",
                "",
                "--ignorefile",
                "",
                "--skip-dirs",
                skip,
                "--cache-dir",
                cache,
                *paths,
            ]
        )
    if proc.returncode != 0:
        raise CheckError(f"trivy failed (exit {proc.returncode}): " + _bundle.tail(proc.stderr))
    findings, examined = parse_report(proc.stdout, os.getcwd())
    total = sum(examined.values())
    if not total:
        return Result(
            findings=findings,
            detail="no Dockerfile or infrastructure configuration was found to examine",
            tool_version=version,
            versions=versions,
        )
    kinds = ", ".join(f"{count} {kind}" for kind, count in sorted(examined.items()))
    return Result(
        findings=findings,
        analyzed=total,
        unit="targets",
        detail=f"{total} configuration target(s) examined ({kinds}); container images not scanned",
        tool_version=version,
        versions=versions,
    )


def _workspace() -> str:
    root = os.environ.get("TMPDIR") or os.environ.get("TEMP") or ""
    if not root or not os.path.isdir(root):
        raise CheckError("no private workspace is available for trivy's cache")
    return root


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
