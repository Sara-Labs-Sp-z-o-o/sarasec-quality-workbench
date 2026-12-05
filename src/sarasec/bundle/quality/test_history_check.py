"""Compare decisive JUnit outcomes across CI runs in one revision and environment."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import _bundle
from _bundle import Artifact, CheckError, Result
from tests_check import parse_report

_REVISION = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_DIGEST = re.compile(r"[a-f0-9]{64}")
_MAX_RUNS = 16


def _literal_path(path: object) -> str:
    if not isinstance(path, str) or any(char in path for char in "*?[") or len(path) > 256:
        raise CheckError("history reports require literal repository-relative paths")
    return _bundle.safe_relative(path).removeprefix("./")


def _unique_index_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise CheckError("JUnit history index contains duplicate fields")
    return fields


def _indexed_reports(index: Artifact) -> tuple[str, dict[str, str | None]]:
    try:
        data = json.loads(index.data.decode("utf-8"), object_pairs_hook=_unique_index_fields)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CheckError("JUnit history index is not valid UTF-8 JSON") from exc
    if (
        not isinstance(data, dict)
        or type(version := data.get("schema_version")) is not int
        or version not in (1, 2)
        or not isinstance(revision := data.get("revision"), str)
        or not _REVISION.fullmatch(revision)
        or not isinstance(environment := data.get("environment"), str)
        or not _IDENTIFIER.fullmatch(environment)
        or not isinstance(runs := data.get("runs"), list)
        or not 2 <= len(runs) <= _MAX_RUNS
    ):
        raise CheckError(
            "expected a version 1 or 2 JUnit history index with a revision, environment and runs"
        )
    ids: set[str] = set()
    reports: dict[str, str | None] = {}
    for run in runs:
        if (
            not isinstance(run, dict)
            or not isinstance(identifier := run.get("id"), str)
            or not _IDENTIFIER.fullmatch(identifier)
            or identifier in ids
        ):
            raise CheckError("history entries require distinct valid run IDs")
        path = _literal_path(run.get("report"))
        if path in reports:
            raise CheckError("history entries require distinct report paths")
        digest = None
        if version == 2:
            digest = run.get("sha256")
            if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
                raise CheckError("version 2 JUnit history entries require a lowercase SHA-256")
        ids.add(identifier)
        reports[path] = digest
    return revision, reports


def run(config: dict[str, Any]) -> Result:
    path = config.get("history_index", "")
    if path == "":
        return Result(unit="test cases", detail="set history_index to a JUnit history index")
    index = _bundle.find_artifacts([_literal_path(path)])
    if not index.found:
        return Result(unit="test cases", detail=_bundle.unreadable(index.missing, "history index"))
    (index_file,) = index.found
    revision, report_paths = _indexed_reports(index_file)
    versions = {"junit-history-index": index.fingerprint(), "junit-history-revision": revision}
    head = os.environ.get("SARASEC_RUN_HEAD_SHA")
    if head is not None and revision != head:
        return Result(
            unit="test cases",
            detail="JUnit history revision differs from the run head",
            versions=versions,
        )
    artifacts = _bundle.find_artifacts(sorted(report_paths))
    if artifacts.found:
        versions["junit-history-reports"] = artifacts.fingerprint()
    digest_index = all(digest is not None for digest in report_paths.values())
    if digest_index:
        missing = report_paths.keys() - {artifact.path for artifact in artifacts.found}
        if missing:
            return Result(
                unit="test cases",
                detail=_bundle.unreadable(
                    (_bundle.clean(path, 80) for path in sorted(missing)), "JUnit history"
                ),
                versions=versions,
            )
    identities: set[tuple[int, int]] = set()
    for artifact in artifacts.found:
        info = Path(artifact.path).stat()
        identity = (info.st_dev, info.st_ino)
        if info.st_ino and identity in identities:
            raise CheckError("history entries must reference distinct report files")
        identities.add(identity)
        expected = report_paths[artifact.path]
        if expected is not None and artifact.digest != expected:
            name = _bundle.clean(artifact.path, 120)
            return Result(
                unit="test cases",
                detail=f"JUnit history report digest differs from its index: {name}",
                versions=versions,
            )
    outcomes: dict[tuple[str, str, str | None], list[str]] = {}
    incomplete: list[str] = []
    root = os.getcwd()
    for artifact in artifacts.found:
        cases, suite_findings, _ = parse_report(artifact, root, validate_aggregate_counts=True)
        if suite_findings:
            incomplete.append(artifact.path)
            continue
        observed: dict[tuple[str, str, str | None], str | None] = {}
        for case in cases:
            if not case.name or not case.classname or case.file_unmapped:
                continue
            case_identity = (case.classname, case.name, case.file)
            verdict = case.verdict()
            decisive = (
                not case.retried and len(case.outcomes) == 1 and verdict in {"passed", "failed"}
            )
            observed[case_identity] = (
                verdict if decisive and case_identity not in observed else None
            )
        for case_identity, outcome in observed.items():
            if outcome is not None:
                outcomes.setdefault(case_identity, []).append(outcome)
    comparable = 0
    findings: list[dict[str, Any]] = []
    for (classname, name, file), statuses in outcomes.items():
        if len(statuses) < 2:
            continue
        comparable += 1
        if set(statuses) == {"passed", "failed"}:
            identity = f"{classname}::{name}"
            findings.append(
                _bundle.finding(
                    "test.history.flaky",
                    "medium",
                    file or index_file.path,
                    f"test passed and failed in the indexed CI history: {identity}",
                    symbol=identity,
                )
            )
    analyzed = 0
    if artifacts.missing:
        detail = _bundle.unreadable(artifacts.missing, "JUnit history")
    elif incomplete:
        unavailable = ", ".join(incomplete)
        detail = f"contradictory suite counts in JUnit history: {unavailable}"
    elif not comparable:
        detail = "no test has decisive outcomes in at least two indexed runs"
    else:
        analyzed = comparable
        detail = f"{comparable} test case(s) compared across {len(artifacts.found)} indexed runs"
        if digest_index:
            detail += " (report digests verified)"
    return Result(
        findings=findings, analyzed=analyzed, unit="test cases", detail=detail, versions=versions
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
