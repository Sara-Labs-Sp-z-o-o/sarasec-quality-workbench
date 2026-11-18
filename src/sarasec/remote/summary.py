"""The versioned artifact exchanged by runners and the summary coordinator."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from sarasec.baseline.load import BaselineError, verified
from sarasec.findings.models import RunRecord, RunStatus

MAX_SUMMARY_BYTES = 4096
RUN_ID_PATTERN = r"^[0-9a-f]{32}$"
TARGET_PATTERN = r"^[a-z0-9][a-z0-9_-]{0,63}$"
REVISION_PATTERN = r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$"
REPOSITORY_PATTERN = r"^[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,100}$"
Count = Annotated[int, Field(ge=0, le=10_000_000)]


class SummaryError(ValueError):
    pass


class RunSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    schema_version: Literal[1]
    run_id: Annotated[str, Field(pattern=RUN_ID_PATTERN)]
    target_id: Annotated[str, Field(pattern=TARGET_PATTERN)]
    repository: Annotated[str, Field(pattern=REPOSITORY_PATTERN)]
    head_sha: Annotated[str, Field(pattern=REVISION_PATTERN)] | None
    report_digest: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    status: RunStatus
    finished_at: Annotated[int, Field(ge=0, le=253402300799)]
    module_count: Count
    finding_count: Count

    @field_validator("schema_version", mode="before")
    @classmethod
    def _schema_version(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("schema version must be an integer")
        return value

    @field_validator("status")
    @classmethod
    def _terminal(cls, status: RunStatus) -> RunStatus:
        if status is RunStatus.RUNNING:
            raise ValueError("only completed runs can be summarized")
        return status


def summarize(record: RunRecord) -> RunSummary:
    """Project a sealed run onto an allowlist of bounded metadata fields."""
    try:
        verified(record)
        finished = datetime.fromisoformat(record.finished_at)
        if finished.tzinfo is None:
            raise ValueError("run timestamp must have a timezone")
        head = record.head_sha
        return RunSummary(
            schema_version=1,
            run_id=record.run_id,
            target_id=record.target_id,
            repository=record.repository,
            head_sha=head if head and re.fullmatch(REVISION_PATTERN, head) else None,
            report_digest=record.report_digest,
            status=record.status,
            finished_at=int(finished.timestamp()),
            module_count=len(record.modules),
            finding_count=sum(len(module.findings) for module in record.modules),
        )
    except BaselineError as exc:
        raise SummaryError("run must have a valid report digest and integrity seal") from exc
    except (ValueError, OverflowError, OSError) as exc:
        raise SummaryError("run metadata cannot be represented in a version 1 summary") from exc


def parse_summary(raw: bytes) -> RunSummary:
    if not raw or len(raw) > MAX_SUMMARY_BYTES:
        raise SummaryError(f"run summary must contain 1 to {MAX_SUMMARY_BYTES} bytes")
    try:
        return RunSummary.model_validate_json(raw)
    except ValidationError as exc:
        raise SummaryError("invalid version 1 run summary") from exc
