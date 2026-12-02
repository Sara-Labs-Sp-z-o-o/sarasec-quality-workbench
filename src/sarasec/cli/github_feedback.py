"""Best-effort source annotations for a policy verdict inside GitHub Actions."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from pathlib import Path

import typer

from sarasec.findings.models import RunRecord
from sarasec.findings.normalizer import normalize_path
from sarasec.findings.redaction import redact

_MAX_ANNOTATIONS = 10
_GITHUB_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def _escape_property(value: str) -> str:
    return value.replace("%", "%25").replace(":", "%3A").replace(",", "%2C")


def _source_path(repo: Path, path: str) -> bool:
    if (
        len(path) > 512
        or not path.isprintable()
        or normalize_path(path) != path
        or redact(path, None) != path
    ):
        return False
    candidate = repo / path
    try:
        return candidate.resolve(strict=True) == candidate and candidate.is_file()
    except (OSError, RuntimeError):
        return False


def _annotations(record: RunRecord, repo: Path, repository: str) -> Iterator[str]:
    if record.verdict is None:
        return
    findings = {
        (module.key, finding.finding_id, finding.fingerprint): finding
        for module in record.modules
        if module.mode == "gate"
        for finding in module.findings
    }
    emitted: set[tuple[str, int, int]] = set()
    for blocker in record.verdict.blocking:
        finding = findings.get((blocker.module, blocker.finding_id, blocker.fingerprint))
        if finding is None or finding.span is None or not _source_path(repo, finding.path):
            continue
        start = finding.span.line_start
        end = finding.span.line_end or start
        location = finding.path, start, end
        if not start <= end <= 2_147_483_647 or location in emitted:
            continue
        emitted.add(location)
        filename = _escape_property(finding.path)
        yield (
            f"::error file={filename},repo={repository},line={start},endLine={end},"
            "title=SaraSec policy finding::A SaraSec check found a policy blocker here. "
            "See the run summary for details."
        )
        if len(emitted) == _MAX_ANNOTATIONS:
            break


def publish_annotations(record: RunRecord, checkout: Path) -> None:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    workspace = os.environ.get("GITHUB_WORKSPACE")
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or not workspace
        or not _GITHUB_REPOSITORY.fullmatch(repository)
        or repository.casefold() != record.repository.casefold()
    ):
        return
    try:
        root = checkout.resolve(strict=True)
        if not root.is_relative_to(Path(workspace).resolve(strict=True)):
            return
        for annotation in _annotations(record, root, repository):
            typer.echo(annotation, err=True)
    except (OSError, RuntimeError):
        # The stored verdict and command exit code remain authoritative.
        return
