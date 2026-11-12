"""security.dependencies: ingest an OSV-Scanner JSON report (plugin protocol 1).

OSV-Scanner needs the network (or a local database) to match packages to advisories, and the host
grants the plugin neither, so this check reads the report the target's own CI produced:

    osv-scanner scan source --all-packages --format json --output reports/osv.json -r .

Without ``--all-packages`` OSV-Scanner lists only vulnerable packages, so a clean scan and a scan
of nothing look identical. The coverage here is the number of packages the report lists, so a
report that lists none is ``incomplete`` and a clean result is only credible with that flag.
Findings are one per advisory group (the advisory and its aliases count once) and point at the
lockfile or manifest the package came from, with the versions that fix it as guidance.

Only OSV-Scanner's JSON shape is accepted. The report carries no tool version, so the identity of
the exact report read is recorded instead.
"""

from __future__ import annotations

import os
import sys
from typing import Any

import _bundle
from _bundle import Artifact, CheckError, Result

HINT = (
    "not configured: set reports to OSV-Scanner JSON "
    "(osv-scanner scan source --all-packages --format json --output reports/osv.json -r .)"
)
_NAMED = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
}


def severity(score: object, named: object) -> str:
    """A CVSS base score (OSV's ``max_severity``) wins; else the database's named severity."""
    try:
        value = (
            float(score)
            if isinstance(score, str | int | float) and not isinstance(score, bool)
            else None
        )
    except ValueError:
        value = None
    if value is not None:
        return (
            "critical"
            if value >= 9
            else "high"
            if value >= 7
            else "medium"
            if value >= 4
            else "low"
        )
    return _NAMED.get(str(named).upper(), "medium") if isinstance(named, str) else "medium"


def fixed_versions(vuln: dict[str, Any], name: str) -> list[str]:
    out: list[str] = []
    for affected in vuln.get("affected") or []:
        package = affected.get("package") if isinstance(affected, dict) else None
        if not isinstance(package, dict) or package.get("name") != name:
            continue
        for rng in affected.get("ranges") or []:
            for event in (rng.get("events") or []) if isinstance(rng, dict) else []:
                fixed = event.get("fixed") if isinstance(event, dict) else None
                if isinstance(fixed, str) and fixed and fixed not in out:
                    out.append(fixed)
    return out[:3]


def _list(value: object, what: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise CheckError(f"OSV report: {what} must be a list")
    return value


def parse_report(artifact: Artifact, root: str) -> tuple[list[dict[str, Any]], int, int]:
    """Return findings, packages listed and sources scanned."""
    data = _bundle.parse_json(artifact)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise CheckError(f"{artifact.path} is not an OSV-Scanner JSON report")
    findings: list[dict[str, Any]] = []
    packages = 0
    results = data["results"]
    for result in results:
        source = result.get("source") if isinstance(result, dict) else None
        if not isinstance(source, dict) or not isinstance(source.get("path"), str):
            raise CheckError(f"OSV report {artifact.path}: a result has no source path")
        path = _bundle.locate(source["path"], root) or artifact.path
        for entry in _list(result.get("packages"), "packages"):
            package = entry.get("package") if isinstance(entry, dict) else None
            if (
                not isinstance(package, dict)
                or not isinstance(package.get("name"), str)
                or not isinstance(package.get("version"), str)
            ):
                raise CheckError(f"OSV report {artifact.path}: a package has no name or version")
            packages += 1
            name, version = package["name"], package["version"]
            vulns: dict[str, dict[str, Any]] = {}
            for v in _list(entry.get("vulnerabilities"), "vulnerabilities"):
                # A dropped entry would leave a package counted as analyzed and clean.
                if not isinstance(v, dict) or not isinstance(v.get("id"), str) or not v["id"]:
                    raise CheckError(
                        f"OSV report {artifact.path}: a vulnerability of {_bundle.clean(name, 64)} "
                        "has no advisory id"
                    )
                vulns[v["id"]] = v
            groups = []
            for g in _list(entry.get("groups"), "groups"):
                if not isinstance(g, dict):
                    raise CheckError(f"OSV report {artifact.path}: a group is not an object")
                groups.append(g)
            seen: set[str] = set()
            batches: list[tuple[list[str], object]] = []
            for group in groups:
                ids = [i for i in _list(group.get("ids"), "ids") if i in vulns]
                if ids:
                    batches.append((ids, group.get("max_severity")))
                    seen.update(ids)
            batches += [([i], None) for i in vulns if i not in seen]
            for ids, score in batches:
                vuln = vulns[ids[0]]
                summary = vuln.get("summary") or str(vuln.get("details", ""))[:120]
                fixes = fixed_versions(vuln, name)
                specific = vuln.get("database_specific")
                named = specific.get("severity") if isinstance(specific, dict) else None
                findings.append(
                    _bundle.finding(
                        ids[0],
                        severity(score, named),
                        path,
                        f"{name} {version} is affected by {ids[0]}"
                        + (f": {summary}" if summary else ""),
                        guidance=f"Upgrade {name} to {' or '.join(fixes)}" if fixes else None,
                        diagnostic=",".join(ids)[:128],
                    )
                )
    return findings, packages, len(results)


def run(config: dict[str, Any]) -> Result:
    patterns = _bundle.option_paths(config, "reports")
    if not patterns:
        return Result(detail=HINT)
    root = os.getcwd()
    artifacts = _bundle.find_artifacts(patterns)
    versions = {"osv-reports": artifacts.fingerprint()} if artifacts.found else {}
    findings: list[dict[str, Any]] = []
    packages = sources = 0
    for artifact in artifacts.found:
        found, count, scanned = parse_report(artifact, root)
        findings += found
        packages += count
        sources += scanned
    if artifacts.missing:
        return Result(
            findings=findings,
            detail=_bundle.unreadable(artifacts.missing, "OSV"),
            versions=versions,
        )
    if not packages:
        return Result(
            findings=findings,
            detail=f"{len(artifacts.found)} report(s) list no packages; "
            "run osv-scanner with --all-packages so a clean result is proven",
            versions=versions,
        )
    return Result(
        findings=findings,
        analyzed=packages,
        unit="packages",
        detail=f"{packages} packages from {sources} source(s) in {len(artifacts.found)} report(s)",
        versions=versions,
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
