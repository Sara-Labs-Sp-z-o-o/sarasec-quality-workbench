"""security.containers_iac: Dockerfile and infrastructure-as-code misconfigurations via Trivy.

Runs ``trivy config`` offline over the checkout (plugin protocol 1). Trivy's embedded checks are
used and nothing is fetched: ``--skip-check-update`` keeps it from downloading the check bundle, and
the target's own ``trivy.yaml`` and ``.trivyignore`` are not read, so they cannot change what is
checked or hide a result. An inline ``trivy:ignore`` or ``tfsec:ignore`` comment is honoured by
Trivy itself and cannot be switched off, so each one in an examined file is reported as a finding
of its own and the suppression is never invisible. A suppression that should stay belongs in a
SaraSec waiver, where it expires.

Only what Trivy actually examined is claimed. Each result is one examined file or, for Terraform,
one module directory (a file inside an examined module is not counted again), listed under the type
Trivy reported, so a target with no Terraform never has Terraform coverage. Trivy skips files it
does not recognise or cannot parse without saying so, so the check also looks for files that name
themselves a Dockerfile or Terraform source and were not examined, and reads Trivy's error log
(a Terraform module that could not be loaded, for one). Either leaves the result ``incomplete``
with the findings kept. No config file at all is ``incomplete``. Images are not scanned.

The matched source lines Trivy includes in its report are never copied into a finding: a
Dockerfile ``ENV`` line can hold the very secret a rule flags. A finding carries the rule's
message, the file and line, and Trivy's resolution text.
"""

from __future__ import annotations

import json
import ntpath
import os
import posixpath
import re
import sys
import tempfile
from collections import Counter
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import _bundle
from _bundle import CheckError, Result

SUPPORTED_MAJOR = 0
SCHEMA_VERSION = 2
MAX_SUPPRESSION_SCANS = 5000
_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
_VERSION = re.compile(r"Version:\s*(\d+)\.(\d+)\.(\d+)")
_SUPPRESSION = re.compile(r"(?i)\b(?:trivy|tfsec):ignore\S*")
_EXPECTED_ERRORS = ("Falling back to embedded checks",)  # the check cache is deliberately absent
Examined = set[tuple[str, str]]


def _join(base: str, is_dir: bool, target: str) -> str:
    """The repository path of a result Trivy reported relative to the path it was given."""
    if not is_dir:
        return base
    joined = posixpath.normpath(posixpath.join(base, target))
    return "<outside-repository>" if joined.startswith("..") or joined.startswith("/") else joined


def parse_report(
    stdout: bytes, base: str = ".", is_dir: bool = True, *, windows_paths: bool = False
) -> tuple[list[dict[str, Any]], Examined]:
    """Return raw misconfigurations and the (path, type) of every examined target.

    ``base`` is the path trivy was given: its results are relative to it.
    """
    try:
        data = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CheckError("trivy output is not valid JSON") from exc
    if not isinstance(data, dict) or data.get("SchemaVersion") != SCHEMA_VERSION:
        raise CheckError(f"trivy output is not report schema version {SCHEMA_VERSION}")
    results = data.get("Results")
    if results is None:
        return [], set()  # a scan that found no config file has no Results key at all
    if not isinstance(results, list):
        raise CheckError("trivy output has an unexpected shape")
    raw: list[dict[str, Any]] = []
    examined: Examined = set()
    for result in results:
        if not isinstance(result, dict) or result.get("Class") != "config":
            raise CheckError("trivy reported a result that is not a configuration scan")
        target, kind = result.get("Target"), result.get("Type")
        if not isinstance(target, str) or not isinstance(kind, str) or not target:
            raise CheckError("trivy result has an unexpected shape")
        if windows_paths:
            target = target.replace("\\", "/")
            if ntpath.splitdrive(target)[0] or target.startswith("/"):
                raise CheckError("trivy reported an absolute configuration path")
        path = _join(base, is_dir, target)
        examined.add((path, _bundle.clean(kind, 40)))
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
                start, end, resource = (
                    cause.get("StartLine"),
                    cause.get("EndLine"),
                    cause.get("Resource"),
                )
            except (KeyError, TypeError, AttributeError) as exc:
                raise CheckError("trivy misconfiguration has an unexpected shape") from exc
            if status != "FAIL":
                continue  # a passed or excepted check is not a finding
            if not isinstance(rule, str) or not isinstance(message, str):
                raise CheckError("trivy misconfiguration has an unexpected shape")
            resolution, avd = item.get("Resolution"), item.get("AVDID")
            raw.append(
                {
                    "rule": rule,
                    "severity": _SEVERITY.get(str(level).upper(), "medium"),
                    "path": path,
                    "message": message or str(item.get("Title", "")),
                    "line": start if isinstance(start, int) else None,
                    "end": end if isinstance(end, int) else None,
                    "resource": resource if isinstance(resource, str) and resource else None,
                    "guidance": resolution if isinstance(resolution, str) else None,
                    "avd": avd if isinstance(avd, str) else None,
                }
            )
    return raw, examined


def to_findings(raw: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Findings with a stable identity.

    Trivy names a Terraform resource but not a Dockerfile stage or a Kubernetes container, so two
    findings of one rule with the same message in one file would share a fingerprint. Those get an
    ordinal in file order, and overlapping scans of one file are merged first.
    """
    unique = {
        (r["path"], r["rule"], r["message"], r["resource"], r["line"], r["end"]): r for r in raw
    }
    ordered = sorted(unique.values(), key=lambda r: (r["path"], r["line"] or 0, r["rule"]))
    seen: Counter[tuple[str, str, str, str | None]] = Counter()
    findings: list[dict[str, Any]] = []
    for r in ordered:
        key = (r["path"], r["rule"], r["message"], r["resource"])
        seen[key] += 1
        context = f"{r['rule']} {r['resource'] or r['message']}"
        if not r["resource"]:
            context += f" #{seen[key]}"
        findings.append(
            _bundle.finding(
                r["rule"],
                r["severity"],
                r["path"],
                r["message"],
                line=r["line"],
                end_line=r["end"],
                symbol=r["resource"],
                context=context,
                guidance=r["guidance"],
                diagnostic=r["avd"],
            )
        )
    return findings


def trivy_errors(stderr: bytes) -> list[str]:
    """The errors Trivy logged that mean something was not examined."""
    out: list[str] = []
    for line in stderr.decode("utf-8", "replace").splitlines():
        parts = line.split("\t")
        if len(parts) < 3 or parts[1].strip() != "ERROR":
            continue
        if any(expected in parts[2] for expected in _EXPECTED_ERRORS):
            continue
        out.append(_bundle.clean(parts[2], 100))
    return out


def _candidate(name: str) -> bool:
    lower = name.lower()
    return lower.startswith(("dockerfile", "containerfile")) or lower.endswith(
        (".dockerfile", ".tf")
    )


def unexamined(paths: list[str], examined: Examined) -> list[str]:
    """Files that name themselves a Dockerfile or Terraform source but were not examined."""
    walk = _bundle.walk_source(("",), paths)
    files = {p for p, _ in examined}
    missing: list[str] = []
    for rel in walk.files:
        name = posixpath.basename(rel)
        if not _candidate(name):
            continue
        if name.lower().endswith(".tf"):
            if rel in files or (posixpath.dirname(rel) or ".") in files:
                continue
        elif rel in files:
            continue
        missing.append(rel)
    missing += [s.text() for s in walk.skipped if _candidate(posixpath.basename(s.path))]
    if walk.truncated:
        missing.append("more than 5000 files: the checkout was not fully listed")
    return missing


def suppressions(examined: Examined) -> tuple[list[dict[str, Any]], list[str]]:
    """One finding per inline suppression comment in an examined file, and what could not be read.

    A file that was not scanned for suppressions could hide a check Trivy never reported, so
    every file left out is named instead of silently passing.
    """
    files: list[str] = []
    gaps: list[str] = []
    for path, kind in sorted(examined):
        if os.path.isdir(path):
            if kind != "terraform":
                continue
            try:
                names = sorted(n for n in os.listdir(path) if n.endswith(".tf"))
            except OSError:
                gaps.append(f"suppression scan could not list {_bundle.clean(path, 60)}")
                continue
            files += [os.path.join(path, n) if path != "." else n for n in names]
        else:
            files.append(path)
    out: list[dict[str, Any]] = []
    unreadable: list[str] = []
    for rel in files[:MAX_SUPPRESSION_SCANS]:
        rel = rel.replace(os.sep, "/")
        text = _bundle.read_source(rel) if os.path.isfile(rel) and not os.path.islink(rel) else None
        if text is None:
            unreadable.append(rel)
            continue
        for number, line in enumerate(text.splitlines(), 1):
            match = _SUPPRESSION.search(line)
            if match:
                out.append(
                    _bundle.finding(
                        "suppression/inline",
                        "low",
                        rel,
                        "An inline comment tells Trivy to ignore a check in this file, so results "
                        "here can be hidden; use a SaraSec waiver, which is visible and expires",
                        line=number,
                        context=f"suppression {number} {match.group(0).lower()}"[:200],
                    )
                )
    if len(files) > MAX_SUPPRESSION_SCANS:
        gaps.append(f"suppression scan stopped after {MAX_SUPPRESSION_SCANS} of {len(files)} files")
    if unreadable:
        names = ", ".join(_bundle.clean(u, 60) for u in unreadable[:2])
        gaps.append(
            f"{len(unreadable)} file(s) not scanned for inline suppressions "
            f"(unreadable, not UTF-8 or too large): {names}"
        )
    return out, gaps


def _is_dir(path: str) -> bool:
    current = ""
    for part in path.split("/"):
        current = posixpath.join(current, part) if current else part
        if os.path.islink(current):
            raise CheckError(f"path crosses a symbolic link: {_bundle.clean(current, 80)}")
    if not os.path.lexists(path):
        raise CheckError(f"path does not exist: {_bundle.clean(path, 80)}")
    return os.path.isdir(path)


def _staged_path(path: str) -> str:
    """Use the on-disk spelling for Trivy and the case-sensitive coverage audit."""
    if path == ".":
        return path
    current = Path(".")
    for part in Path(path).parts:
        with os.scandir(current) as entries:
            name = next(
                (
                    entry.name
                    for entry in entries
                    if ntpath.normcase(entry.name) == ntpath.normcase(part)
                ),
                None,
            )
        if name is None or not os.path.samefile(current / part, current / name):
            raise CheckError(
                f"path does not exist in the staged checkout: {_bundle.clean(path, 80)}"
            )
        current /= name
    return _bundle.safe_relative(current.as_posix())


def _scan(
    base: str, is_dir: bool, cache: str, trivy: str, *, windows_staged: bool
) -> tuple[list[dict[str, Any]], Examined, list[str]]:
    skip = ",".join(f"**/{name}" for name in sorted(_bundle.SKIP_DIRS))
    offline_options = ["--skip-version-check"] if windows_staged else []
    proc = _bundle.run_tool(
        [
            trivy,
            "config",
            "--format",
            "json",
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
            *offline_options,
            base,
        ]
    )
    if proc.returncode != 0:
        raise CheckError(f"trivy failed (exit {proc.returncode}): " + _bundle.tail(proc.stderr))
    raw, examined = parse_report(
        proc.stdout, base.removeprefix("./"), is_dir, windows_paths=windows_staged
    )
    return raw, examined, trivy_errors(proc.stderr)


def run(config: dict[str, Any]) -> Result:
    staged_tool = os.environ.get("SARASEC_WINDOWS_TRIVY")
    scopes = {_bundle.safe_relative(p) for p in _bundle.option_paths(config, "paths")} or {"."}
    paths = sorted({_staged_path(path) if staged_tool else path for path in scopes})
    kinds = {path: _is_dir(path) for path in paths}
    trivy = staged_tool or "trivy"
    probe = _bundle.run_tool([trivy, "--version"], timeout=60)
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
    raw: list[dict[str, Any]] = []
    examined: Examined = set()
    problems: list[str] = []
    workspace = _workspace()
    # The host removes the disposable AppContainer profile after the scan.
    cache_dir = (
        nullcontext(os.path.join(workspace, "trivy-cache"))
        if staged_tool
        else tempfile.TemporaryDirectory(prefix="trivy-", dir=workspace)
    )
    with cache_dir as cache:
        for path in paths:
            found, seen, errors = _scan(
                path, kinds[path], cache, trivy, windows_staged=bool(staged_tool)
            )
            raw += found
            examined |= seen
            problems += [e for e in errors if e not in problems]
    # A file inside an examined Terraform module is part of that module, not another target.
    units = {
        (path, kind)
        for path, kind in examined
        if path == "." or (posixpath.dirname(path) or ".", kind) not in examined
    }
    ignored, unscanned = suppressions(examined)
    findings = to_findings(raw) + ignored
    gaps = [f"trivy error: {p}" for p in problems[:3]]
    missed = unexamined(paths if paths != ["."] else [], examined)
    if missed:
        gaps.append(f"not examined by trivy: {', '.join(missed[:3])}")
    gaps += unscanned
    if not units:
        gaps.insert(0, "no Dockerfile or infrastructure configuration was found to examine")
        return Result(
            findings=findings, detail="; ".join(gaps), tool_version=version, versions=versions
        )
    by_type = ", ".join(f"{n} {k}" for k, n in sorted(Counter(k for _, k in units).items()))
    if gaps:
        return Result(  # no coverage claimed: part of the configuration was not examined
            findings=findings,
            detail=f"not fully examined ({'; '.join(gaps)}); examined {len(units)} target(s) "
            f"({by_type})",
            tool_version=version,
            versions=versions,
        )
    return Result(
        findings=findings,
        analyzed=len(units),
        unit="targets",
        detail=f"{len(units)} configuration target(s) examined ({by_type}); container images and "
        "dependency, VCS and cache directories not scanned",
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
