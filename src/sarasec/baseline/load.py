"""Load a baseline run and decide whether it can be trusted as the base of this run.

Two outcomes are kept apart on purpose. A baseline that is corrupt or belongs to another
target is a configuration error and stops the command. A baseline that is intact but cannot be
shown to describe the base revision is *unusable*: the run continues, nothing is classified,
and gate findings make the run incomplete rather than guessing.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from sarasec.baseline.lines import MAX_DIFF_BYTES, LineMap, parse_diff
from sarasec.baseline.renames import MAX_RENAME_BYTES, parse_renames
from sarasec.core.runner import SEAL_VERSION, compute_seal, recompute_report_digest
from sarasec.findings.models import RunRecord

MAX_BASELINE_BYTES = 64 * 1024 * 1024


class BaselineError(Exception):
    pass


def _read_comparison_file(path: Path, label: str, limit: int) -> bytes:
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise BaselineError(f"{label} must be a regular file: {path}")
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise BaselineError(f"{label} must be a regular file: {path}")
            data = source.read(limit + 1)
    except OSError as exc:
        raise BaselineError(f"cannot read {label}: {exc.strerror}: {path}") from exc
    if len(data) > limit:
        raise BaselineError(f"{label} is larger than {limit} bytes")
    return data


def load_diff(path: Path | None) -> LineMap | None:
    if path is None:
        return None
    data = _read_comparison_file(path, "diff", MAX_DIFF_BYTES)
    line_map = parse_diff(data.decode("utf-8", errors="surrogateescape"), strict=True)
    if not line_map.reliable:
        raise BaselineError(
            "diff is invalid or could not be read reliably. "
            "Regenerate it with git diff --no-color -U0 -M BASE HEAD"
        )
    return line_map


def load_renames(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    data = _read_comparison_file(path, "rename list", MAX_RENAME_BYTES)
    return parse_renames(data.decode("utf-8", errors="surrogateescape"))


@dataclass(frozen=True)
class ComparisonFiles:
    lines: LineMap | None
    renames: dict[str, str]


def load_comparison_files(diff: Path | None, renames: Path | None) -> ComparisonFiles:
    """Combine rename evidence only when the two inputs agree."""
    lines = load_diff(diff)
    names = load_renames(renames)
    if lines is not None:
        if any(new in lines.renames and lines.renames[new] != old for new, old in names.items()):
            raise BaselineError("diff and rename list disagree about a moved path")
        names = {**lines.renames, **names}
        if len(set(names.values())) != len(names):
            raise BaselineError("diff and rename list do not identify one-to-one moves")
    return ComparisonFiles(lines, names)


def load_baseline_file(path: Path) -> RunRecord:
    """Read a run report exported as JSON and verify that it is intact."""
    try:
        size = path.stat().st_size
        if size > MAX_BASELINE_BYTES:
            raise BaselineError(f"baseline is larger than {MAX_BASELINE_BYTES} bytes")
        raw = path.read_bytes()
    except OSError as exc:
        raise BaselineError(f"cannot read baseline: {exc.strerror}: {path}") from exc
    try:
        record = RunRecord.model_validate_json(raw)
    except ValidationError as exc:
        raise BaselineError(
            f"baseline is not a sarasec run report ({exc.error_count()} problem(s))"
        ) from exc
    return verified(record)


def verified(record: RunRecord) -> RunRecord:
    """Refuse a report whose content or claimed identity was changed after the scan.

    The report digest covers the findings and results; the seal adds target, repository,
    revisions, context, profile and the plan and manifest digests. A report without a seal
    predates it and is refused: regenerate it. This detects corruption and edits. It does not
    authenticate the producer: protect the artifact the way you protect any CI artifact that
    others rely on.
    """
    if recompute_report_digest(record) != record.report_digest:
        raise BaselineError("baseline content does not match its report digest")
    if record.integrity is None:
        raise BaselineError(
            f"baseline has no integrity seal (v{SEAL_VERSION}); it predates sealing, so"
            " regenerate it with this version of sarasec"
        )
    if record.integrity != compute_seal(record):
        raise BaselineError(
            "baseline identity does not match its integrity seal"
            " (target, repository, revision, context, profile or digests were changed)"
        )
    return record


def check_target(baseline: RunRecord, target_id: str, repository: str) -> None:
    if baseline.target_id != target_id or baseline.repository != repository:
        raise BaselineError(
            f"baseline is for {baseline.repository} / {baseline.target_id},"
            f" not {repository} / {target_id}"
        )


def checkout_unusable_reason(baseline: RunRecord) -> str | None:
    """Explain why recorded checkout observations cannot support a baseline revision."""
    checkout = baseline.checkout
    if checkout is not None and (
        checkout.state_before != "clean"
        or checkout.state_after != "clean"
        or checkout.revision_matches is not True
        or checkout.observed_head != checkout.head_after
    ):
        return "the baseline checkout was dirty or its revision could not be verified"
    return None


def unusable_reason(baseline: RunRecord, head: RunRecord) -> str | None:
    """Why this baseline cannot stand for the base of ``head``; raises if it is the wrong target."""
    check_target(baseline, head.target_id, head.repository)
    if reason := checkout_unusable_reason(baseline):
        return reason
    if head.base_sha is None:
        return "the base revision of this run is unknown (pass --base)"
    if baseline.head_sha is None:
        return "the baseline does not record which revision it scanned"
    if baseline.head_sha != head.base_sha:
        return (
            f"the baseline scanned {baseline.head_sha[:12]}, not the base revision"
            f" {head.base_sha[:12]}"
        )
    return None
