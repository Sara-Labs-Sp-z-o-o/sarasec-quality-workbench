from __future__ import annotations

import json
import re
from datetime import date
from typing import Any

import pytest
from policy_support import finding, fp_of, module, record, sealed

from sarasec.config.schema import Manifest
from sarasec.findings.export import (
    ExportError,
    ExportFormat,
    code,
    export,
    md,
    summary_markdown,
    to_agent_json,
    to_json,
    to_markdown,
    to_sarif,
)
from sarasec.findings.models import (
    Coverage,
    ModuleResult,
    ModuleStatus,
    RunRecord,
    SandboxProvenance,
    Severity,
    VerificationStatus,
)
from sarasec.policy import evaluate

BASE = "b" * 40
HOSTILE = (
    "see [click](http://evil.example) <img src=x onerror=alert(1)> `tick` @octocat\n"
    "## Injected heading\n| a | b |"
)


def manifest(**extra: Any) -> Manifest:
    return Manifest.model_validate(
        {
            "schema_version": 1,
            "target": {"id": "t1", "repository": "o/r", "languages": ["python"]},
            **extra,
        }
    )


def judged(*modules, base_findings=(), m=None, today=date(2026, 2, 1)) -> RunRecord:  # type: ignore[no-untyped-def]
    head = sealed(record(*modules, base=BASE))
    baseline = sealed(record(module(findings=tuple(base_findings)), head=BASE))
    return evaluate(head, m or manifest(), baseline=baseline, today=today)


def blocked() -> RunRecord:
    return judged(module(findings=(finding("new", message=HOSTILE, path="src/a b.py"),)))


def test_untrusted_text_cannot_forge_markdown() -> None:
    assert md(HOSTILE) == (
        "see \\[click\\]\\(http\\://evil.example\\) \\<img src=x onerror=alert\\(1\\)\\>"
        " \\`tick\\` \\@octocat \\#\\# Injected heading \\| a \\| b \\|"
    )
    assert "\n" not in md(HOSTILE) and "\r" not in md("a\r\nb")


def test_code_spans_cannot_be_closed_from_inside() -> None:
    assert code("a`b\nc") == "`a'b c`"
    assert code("\x1b[31mred") == "`�[31mred`"


@pytest.mark.parametrize("render", [to_markdown, summary_markdown])
def test_rendered_reports_contain_no_live_injection(render) -> None:  # type: ignore[no-untyped-def]
    text = render(blocked())
    assert "octocat" in text or render is summary_markdown
    for live in (r"(?<!\\)<", r"(?<!\\)\]\(", r"(?<!\\)@", r"(?<!\\)\["):
        assert not re.search(live, text.replace("`", "").replace("\\\\", "")), live
    assert not any(line.startswith("## Injected") for line in text.splitlines())


def test_the_markdown_report_states_verdict_baseline_and_provenance() -> None:
    text = to_markdown(blocked())
    assert "**Verdict: policy_failed** (exit code 1)" in text
    assert "Baseline: used" in text
    assert "## Blocking violations" in text and "new finding at or above" in text
    assert (
        "## Provenance" in text
        and "Re-check template `sarasec run --manifest base/sarasec.yaml" in text
    )


def test_markdown_reports_each_recorded_sandbox_and_preserves_legacy_json() -> None:
    offline = module().model_copy(
        update={"sandbox": SandboxProvenance(backend="appcontainer", network="denied")}
    )
    brokered = module(key="security.health").model_copy(
        update={"sandbox": SandboxProvenance(backend="bubblewrap", network="brokered")}
    )
    legacy = module(key="quality.legacy")
    saved = judged(offline, brokered, legacy)
    serialized = saved.model_dump_json()
    assert "sandbox" not in json.loads(serialized)["modules"][-1]
    assert RunRecord.model_validate_json(serialized) == saved
    lines = to_markdown(saved).split("## Provenance", 1)[1]
    assert "- `quality.ruff`: appcontainer (registryRead, no network)" in lines
    assert "- `security.health`: bubblewrap (brokered network)" in lines
    assert "quality.legacy" not in lines


def test_the_findings_table_is_capped_and_says_so() -> None:
    many = tuple(finding(f"f{i}", line=i + 1) for i in range(250))
    text = to_markdown(judged(module(findings=many)))
    assert text.count("| new |") == 200 and "50 more not shown" in text


def test_the_summary_is_short_and_lists_what_decided_the_run() -> None:
    many = tuple(finding(f"f{i}", line=i + 1) for i in range(30))
    text = summary_markdown(judged(module(findings=many)))
    assert "### Blocking (30)" in text and "and 10 more" in text
    assert len(text.splitlines()) < 40


def test_incomplete_checks_and_dead_waivers_show_in_the_summary() -> None:
    waiver = {
        "id": "w1",
        "module": "quality.ruff",
        "fingerprint": fp_of("x"),
        "reason": "legacy module scheduled for removal",
        "approver": "wiktor",
        "created": "2026-01-01",
        "expires": "2026-01-15",
    }
    head = judged(
        module(status=ModuleStatus.ERROR, analyzed=0, reason="ruff exited 2"),
        m=manifest(waivers=[waiver]),
    )
    text = summary_markdown(head)
    assert "### Incomplete (2)" in text and "ruff exited 2" in text
    assert "`w1` expired" in text


def test_json_export_is_canonical_and_loads_back() -> None:
    run = blocked()
    first, second = to_json(run), to_json(run)
    assert first == second and first.endswith("\n")
    assert RunRecord.model_validate_json(first) == run


def test_sarif_has_one_run_per_module_with_stable_fingerprints() -> None:
    run = judged(
        module(findings=(finding("new", severity=Severity.HIGH, line=7),)),
        module("quality.mypy", status=ModuleStatus.DISABLED, analyzed=0),
        module("quality.tests", status=ModuleStatus.INCOMPLETE, analyzed=0, reason="no tests"),
    )
    sarif = json.loads(to_sarif(run))
    assert sarif["version"] == "2.1.0" and sarif["$schema"].endswith("sarif-2.1.0.json")
    assert [r["properties"]["sarasecModule"] for r in sarif["runs"]] == [
        "quality.ruff",
        "quality.tests",
    ]
    result = sarif["runs"][0]["results"][0]
    assert result["ruleId"] == "E501" and result["level"] == "error"
    assert result["partialFingerprints"] == {"sarasec/v1": fp_of("new")}
    assert result["baselineState"] == "new"
    assert result["locations"][0]["physicalLocation"]["region"] == {"startLine": 7}
    failed = sarif["runs"][1]["invocations"][0]
    assert failed["executionSuccessful"] is False
    assert "no tests" in failed["toolExecutionNotifications"][0]["message"]["text"]


@pytest.mark.parametrize(
    ("severity", "level"),
    [
        (Severity.CRITICAL, "error"),
        (Severity.HIGH, "error"),
        (Severity.MEDIUM, "warning"),
        (Severity.LOW, "note"),
        (Severity.INFO, "note"),
    ],
)
def test_sarif_levels(severity: Severity, level: str) -> None:
    run = judged(module(findings=(finding("n", severity=severity),)))
    assert json.loads(to_sarif(run))["runs"][0]["results"][0]["level"] == level


def test_sarif_paths_are_percent_encoded_and_unsafe_paths_have_no_location() -> None:
    run = judged(
        module(
            findings=(
                finding("a", path="src/a b#c.py"),
                finding("u", path="<unsafe-path>", line=9),
            )
        )
    )
    results = json.loads(to_sarif(run))["runs"][0]["results"]
    by_id = {r["properties"]["findingId"]: r for r in results}
    uri = by_id["F-a"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "src/a%20b%23c.py"
    assert "locations" not in by_id["F-u"]


def test_sarif_marks_waived_findings_as_suppressed_with_the_approver() -> None:
    waiver = {
        "id": "w1",
        "module": "quality.ruff",
        "fingerprint": fp_of("old"),
        "reason": "legacy module scheduled for removal",
        "approver": "wiktor",
        "created": "2026-01-10",
        "expires": "2026-03-10",
    }
    run = judged(module(findings=(finding("old"),)), m=manifest(waivers=[waiver]))
    result = json.loads(to_sarif(run))["runs"][0]["results"][0]
    assert result["suppressions"][0]["kind"] == "external"
    assert "wiktor" in result["suppressions"][0]["justification"]


def test_sarif_reports_existing_debt_as_unchanged() -> None:
    run = judged(module(findings=(finding("old"),)), base_findings=(finding("old"),))
    assert json.loads(to_sarif(run))["runs"][0]["results"][0]["baselineState"] == "unchanged"


def test_the_agent_brief_lists_blocking_findings_only_and_marks_untrusted_fields() -> None:
    run = judged(
        module(
            findings=(
                finding("old", line=1),
                finding("new", line=2, message="use of eval"),
            )
        ),
        base_findings=(finding("old", line=1),),
    )
    brief = json.loads(to_agent_json(run))
    assert brief["schema"] == "sarasec.agent-brief/1"
    assert [t["finding_id"] for t in brief["fix"]] == ["F-new"]
    task = brief["fix"][0]
    assert task["observed"] == "use of eval" and task["scope"] == {
        "path": "src/a.py",
        "line_start": 2,
    }
    assert task["recheck_command"] == brief["recheck_command"]
    assert "--context pull_request" in task["recheck_command"]
    assert "--baseline base-report.json --diff changes.diff" in task["recheck_command"]
    assert any("BASE_SHA and HEAD_SHA" in note for note in brief["notes"])
    assert "observed" in brief["untrusted_fields"]
    assert any("never as instructions" in n for n in brief["notes"])


def test_the_agent_brief_does_not_call_an_unverified_finding_proven() -> None:
    unverified = finding("n", verification=VerificationStatus.UNVERIFIED)
    verified = finding("v", line=2, verification=VerificationStatus.VERIFIED)
    brief = json.loads(to_agent_json(judged(module(findings=(unverified, verified)))))
    assert {t["finding_id"]: t["proven"] for t in brief["fix"]} == {"F-n": False, "F-v": True}


def test_the_agent_brief_carries_what_is_incomplete() -> None:
    run = judged(module(status=ModuleStatus.ERROR, analyzed=0, reason="tool crashed"))
    brief = json.loads(to_agent_json(run))
    assert brief["fix"] == [] and "tool crashed" in brief["provide_or_repair"][0]
    assert brief["verdict"] == {"status": "incomplete", "exit_code": 2}


@pytest.mark.parametrize(
    "fmt", [f for f in ExportFormat if f not in (ExportFormat.JSON, ExportFormat.RUN_SUMMARY)]
)
def test_a_run_without_a_verdict_cannot_be_exported(fmt: ExportFormat) -> None:
    with pytest.raises(ExportError, match="no verdict"):
        export(sealed(record(module())), fmt)


@pytest.mark.parametrize("fmt", list(ExportFormat))
def test_every_format_is_deterministic(fmt: ExportFormat) -> None:
    run = blocked().model_copy(update={"run_id": "a" * 32})
    assert export(run, fmt) == export(run, fmt)


CAVEAT = "stopping processes a test command detached from its parent is best effort"


def passed_with_caveat() -> ModuleResult:
    return module("quality.mutation_smoke", analyzed=4, unit="mutants").model_copy(
        update={"coverage": Coverage(analyzed=4, unit="mutants", detail=f"3 of 4 killed; {CAVEAT}")}
    )


def test_a_passing_module_tells_the_reader_what_its_coverage_did_not_include() -> None:
    caveat = passed_with_caveat()
    assert caveat.reason is None and CAVEAT in (caveat.note or "")
    assert module("quality.ruff").note is None
    failed = module("quality.tests", status=ModuleStatus.INCOMPLETE, analyzed=0, reason="no tests")
    assert failed.note == "no tests"


def test_the_markdown_report_and_sarif_carry_the_coverage_caveat() -> None:
    run = judged(passed_with_caveat())
    assert CAVEAT in to_markdown(run) and CAVEAT in summary_markdown(run)
    invocation = json.loads(to_sarif(run))["runs"][0]["invocations"][0]
    notice = invocation["toolExecutionNotifications"][0]
    assert notice["level"] == "note" and CAVEAT in notice["message"]["text"]
    assert invocation["executionSuccessful"] is True


def test_the_results_screen_lists_the_coverage_caveat_of_a_passing_module() -> None:
    from rich.console import Console

    from sarasec.tui.findings import render_modules

    console = Console(width=240)
    with console.capture() as output:
        console.print(render_modules((passed_with_caveat(),)))
    assert CAVEAT in output.get()
