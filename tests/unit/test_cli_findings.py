from __future__ import annotations

from policy_support import finding, module, record
from typer.testing import CliRunner

from sarasec.cli.app import app
from sarasec.core.store import Store
from sarasec.findings.models import BaselineRelation, VerificationStatus

runner = CliRunner()


def test_target_reads_latest_available_report_for_that_target() -> None:
    store = Store()
    older = record(module(findings=(finding(rule="OLD"),)), target="demo")
    store.save_run(older)
    latest = record(module(findings=(finding(rule="LATEST"),)), target="demo").model_copy(
        update={"run_id": "r2"}
    )
    store.save_run(latest)
    store.save_run(
        record(module(findings=(finding(rule="OTHER"),)), target="other").model_copy(
            update={"run_id": "r3", "started_at": "2026-01-03T00:00:00+00:00"}
        )
    )
    store.begin_run("r4", "demo", "2026-01-04T00:00:00+00:00")

    result = runner.invoke(app, ["findings", "list", "--target", "demo"])
    assert result.exit_code == 0, result.output
    assert "run r2  target demo" in result.output
    assert "LATEST" in result.output
    assert "OLD" not in result.output
    assert "OTHER" not in result.output

    result = runner.invoke(app, ["findings", "list", "--run-id", older.run_id])
    assert result.exit_code == 0, result.output
    assert "OLD" in result.output


def test_new_only_uses_stored_relations_and_sanitizes_terminal_text() -> None:
    rows = (
        finding(
            "n",
            rule="NEW",
            relation=BaselineRelation.NEW,
            path="src/token.py",
            message=(
                'new\tmessage\x1b[2J\nnext {"access_token":"synthetic old value"}'
                "\nAuthorization: [REDACTED] synthetic_credential"
            ),
            verification=VerificationStatus.REVIEW_REQUIRED,
        ),
        finding("r", rule="REGRESSED", relation=BaselineRelation.REGRESSED),
        finding("e", rule="EXISTING", relation=BaselineRelation.EXISTING),
        finding("u", rule="UNCLASSIFIED"),
    )
    store = Store()
    store.save_run(record(module(findings=rows)))
    selection = ["findings", "list", "--run-id", "r1"]
    result = runner.invoke(app, [*selection, "--new-only"])
    assert result.exit_code == 0, result.output
    assert result.output.splitlines()[1:] == [
        "new\tmedium\treview_required\tquality.ruff\tNEW\tsrc/token.py:3\t"
        'new�message�next {"access_token":[REDACTED]}�Authorization: [REDACTED]'
    ]

    result = runner.invoke(app, selection)
    assert result.exit_code == 0, result.output
    assert all(row.rule_id in result.output for row in rows)


def test_empty_filtered_report_is_distinct_from_a_missing_report() -> None:
    Store().save_run(record(module(findings=(finding(),))))
    result = runner.invoke(app, ["findings", "list", "--target", "t1", "--new-only"])
    assert result.exit_code == 0, result.output
    assert "baseline not evaluated" in result.output
    assert "no findings classified as new" in result.output

    result = runner.invoke(app, ["findings", "list", "--target", "missing"])
    assert result.exit_code == 3, result.output
    assert "no stored report for target 'missing'" in result.output


def test_search_composes_with_new_only_and_matches_verification_exactly() -> None:
    Store().save_run(
        record(
            module(
                findings=(
                    finding("wanted", relation=BaselineRelation.NEW, rule="WANTED"),
                    finding(
                        "unknown",
                        relation=BaselineRelation.NEW,
                        rule="UNKNOWN",
                        verification=VerificationStatus.UNVERIFIED,
                    ),
                    finding("existing", relation=BaselineRelation.EXISTING, rule="EXISTING"),
                ),
            ),
        ),
    )
    result = runner.invoke(
        app,
        [
            "findings",
            "list",
            "--run-id",
            "r1",
            "--new-only",
            "--search",
            "verification:verified src/",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "WANTED" in result.output
    assert "UNKNOWN" not in result.output and "EXISTING" not in result.output
