from __future__ import annotations

import pytest
from policy_support import finding, module, record, sealed
from typer.testing import CliRunner

from sarasec.cli.app import app
from sarasec.core.store import Store
from sarasec.findings.models import RunStatus
from sarasec.remote.summary import MAX_SUMMARY_BYTES, SummaryError, parse_summary, summarize


def test_cli_exports_allowlisted_metadata_only() -> None:
    source = record(
        module(
            key="private-module",
            reason="private-reason",
            findings=(finding(path="private/path.py", message="private-message"),),
        ),
        head="a" * 40,
        status=RunStatus.INCOMPLETE,
    ).model_copy(update={"run_id": "a" * 32})
    Store().save_run(sealed(source))
    result = CliRunner().invoke(
        app, ["export", "--run-id", source.run_id, "--format", "run-summary"]
    )
    assert result.exit_code == 0, result.output
    assert "private" not in result.stdout
    summary = parse_summary(result.stdout.encode())
    assert summary.status is RunStatus.INCOMPLETE
    assert (summary.module_count, summary.finding_count) == (1, 1)
    assert summary.head_sha == source.head_sha


def test_summary_requires_intact_report() -> None:
    source = sealed(record(head=None).model_copy(update={"run_id": "b" * 32}))
    with pytest.raises(SummaryError, match="integrity seal"):
        summarize(source.model_copy(update={"repository": "wrong/target"}))


@pytest.mark.parametrize(
    "body",
    [
        b" " * (MAX_SUMMARY_BYTES + 1),
        b'{"schema_version":true}',
        b'{"schema_version":2}',
    ],
)
def test_rejects_invalid_artifact(body: bytes) -> None:
    with pytest.raises(SummaryError):
        parse_summary(body)


def test_a_revision_label_does_not_enter_a_summary() -> None:
    source = sealed(record(head="private-branch").model_copy(update={"run_id": "b" * 32}))
    assert summarize(source).head_sha is None
