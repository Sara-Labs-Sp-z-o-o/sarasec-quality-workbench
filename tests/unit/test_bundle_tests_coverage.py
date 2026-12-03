"""Default bundle: JUnit test results and coverage reports (E-BPR03). Reports are synthetic."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import changed_coverage_check
import coverage_check
import pytest
import tests_check
from _bundle import Artifact, CheckError
from bundle_support import (
    PLUGIN_ID,
    QUALITY_DIR,
    manifest,
    module_of,
    registry_with_bundle,
    run_key,
)

from sarasec.core.planner import Context, PlanError, build_plan
from sarasec.core.store import Store
from sarasec.findings.models import ModuleStatus, RunStatus
from sarasec.plugins.package import copy_package, package_digest
from sarasec.plugins.registry import load_registry, register_package

JUNIT = """\
<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="pytest" errors="1" failures="1" skipped="1" tests="4">
    <testcase classname="tests.test_a" name="test_ok" file="tests/test_a.py" time="0.01"/>
    <testcase classname="tests.test_a" name="test_bad" file="tests/test_a.py">
      <failure message="assert 1 == 2">Traceback secret-token-123</failure>
    </testcase>
    <testcase classname="tests.test_b" name="test_skip"><skipped type="pytest.skip"/></testcase>
    <testcase classname="tests.test_b" name="test_err">
      <error message="fixture 'db' not found">setup</error>
    </testcase>
  </testsuite>
</testsuites>
"""


def junit(*cases: str, suite: str = 'name="s"') -> str:
    return f"<testsuites><testsuite {suite}>{''.join(cases)}</testsuite></testsuites>"


def case(name: str, body: str = "", cls: str = "t.T") -> str:
    return f'<testcase classname="{cls}" name="{name}">{body}</testcase>'


FAIL = '<failure message="boom"/>'
SKIP = "<skipped/>"


def art(text: str, path: str = "reports/r.xml") -> Artifact:
    return Artifact(path, text.encode(), "0" * 64)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "reports").mkdir(parents=True)
    (r / "src").mkdir()
    (r / "src" / "a.py").write_text("x = 1\n")
    return r


def put(repo: Path, name: str, text: str) -> None:
    (repo / name).write_text(text)


def reports(*names: str, **more: Any) -> dict[str, Any]:
    return {"reports": list(names), **more}


# ---- JUnit parsing ---------------------------------------------------------------------


def verdicts(text: str, tmp_path: Path) -> dict[str, str]:
    cases, _, _ = tests_check.parse_report(art(text), str(tmp_path))
    return {c.name: c.verdict() for c in cases}


def test_junit_outcomes_are_distinguished(tmp_path: Path) -> None:
    assert verdicts(JUNIT, tmp_path) == {
        "test_ok": "passed",
        "test_bad": "failed",
        "test_skip": "skipped",
        "test_err": "errored",
    }


def test_a_test_reported_twice_with_mixed_outcomes_is_flaky(tmp_path: Path) -> None:
    text = junit(case("a", FAIL), case("a"), case("b", FAIL), case("b", FAIL), case("c"))
    assert verdicts(text, tmp_path) == {"a": "flaky", "b": "failed", "c": "passed"}


def test_runner_retry_markers_make_a_passing_test_flaky(tmp_path: Path) -> None:
    text = junit(case("a", '<flakyFailure message="x"/>'), case("b", '<rerunFailure message="x"/>'))
    assert verdicts(text, tmp_path) == {"a": "flaky", "b": "flaky"}


def test_same_test_in_different_reports_is_not_a_retry(tmp_path: Path) -> None:
    first, _, _ = tests_check.parse_report(art(junit(case("a", FAIL)), "r1.xml"), str(tmp_path))
    second, _, _ = tests_check.parse_report(art(junit(case("a")), "r2.xml"), str(tmp_path))
    assert [c.verdict() for c in (*first, *second)] == ["failed", "passed"]


def test_suite_that_failed_without_test_cases_is_reported(tmp_path: Path) -> None:
    _, findings, _ = tests_check.parse_report(
        art('<testsuite name="collect" errors="2" tests="0"/>'), str(tmp_path)
    )
    assert [f["rule_id"] for f in findings] == ["test.suite-error"]


@pytest.mark.parametrize(
    "text", ["<report/>", "<html/>", "not xml", '<!DOCTYPE x [<!ENTITY a "b">]><testsuites/>']
)
def test_junit_refuses_other_documents(text: str, tmp_path: Path) -> None:
    with pytest.raises(CheckError):
        tests_check.parse_report(art(text), str(tmp_path))


def suite_findings(text: str, tmp_path: Path) -> list[str]:
    _, findings, _ = tests_check.parse_report(art(text), str(tmp_path))
    return [f["message"] for f in findings]


def test_suite_that_declares_a_failure_its_cases_do_not_show_is_reported(tmp_path: Path) -> None:
    text = (
        '<testsuite name="s" tests="2" failures="1">'
        + case("pass")
        + case("other")
        + "</testsuite>"
    )
    (message,) = suite_findings(text, tmp_path)
    assert "declares 1 failures but its test cases show 0" in message
    errors = '<testsuite name="s" errors="2">' + case("a", "<error/>") + case("b") + "</testsuite>"
    (message,) = suite_findings(errors, tmp_path)
    assert "declares 2 errors but its test cases show 1" in message


def test_consistent_and_nested_suites_raise_no_mismatch(tmp_path: Path) -> None:
    consistent = '<testsuite name="s" failures="1">' + case("a", FAIL) + case("b") + "</testsuite>"
    assert suite_findings(consistent, tmp_path) == []
    nested = (
        '<testsuites><testsuite name="outer" failures="1">'
        + case("a")
        + '<testsuite name="inner">'
        + case("b", FAIL)
        + "</testsuite></testsuite></testsuites>"
    )
    assert suite_findings(nested, tmp_path) == [], "failures counted in a nested suite satisfy it"
    fewer = '<testsuite name="s" failures="0">' + case("a", FAIL) + "</testsuite>"
    assert suite_findings(fewer, tmp_path) == [], "an extra real failure is still a failure"


def test_declared_suite_failure_is_not_green_through_the_host(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/junit.xml", '<testsuite name="s" failures="1">' + case("a") + "</testsuite>")
    module = module_of(run_key(tmp_path, repo, "quality.tests", reports("reports/junit.xml")))
    assert module.status is ModuleStatus.FINDINGS
    assert [f.rule_id for f in module.findings] == ["test.suite-error"]


# ---- JUnit through the host ------------------------------------------------------------


def test_junit_failures_errors_and_skips(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/junit.xml", JUNIT)
    record = run_key(tmp_path, repo, "quality.tests", reports("reports/junit.xml"))
    module = module_of(record)
    assert module.status is ModuleStatus.FINDINGS
    by_rule = {f.rule_id: f for f in module.findings}
    assert set(by_rule) == {"test.failed", "test.error"}
    assert by_rule["test.failed"].path == "tests/test_a.py"
    assert by_rule["test.error"].path == "reports/junit.xml", "no file attribute: the report"
    assert by_rule["test.failed"].symbol == "tests.test_a::test_bad"
    assert module.coverage and (module.coverage.analyzed, module.coverage.unit) == (3, "tests")
    assert module.coverage.detail and "1 skipped" in module.coverage.detail
    assert record.scanner_versions["junit-reports"].startswith("sha256:")


def test_passing_tests_with_some_skipped_pass(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/junit.xml", junit(case("a"), case("b"), case("c", SKIP)))
    record = run_key(tmp_path, repo, "quality.tests", reports("reports/junit.xml"))
    module = module_of(record)
    assert module.status is ModuleStatus.PASSED and record.status is RunStatus.PASSED
    assert module.coverage and module.coverage.analyzed == 2


def test_no_tests_discovered_is_not_green(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/junit.xml", junit())
    record = run_key(tmp_path, repo, "quality.tests", reports("reports/junit.xml"))
    module = module_of(record)
    assert module.status is ModuleStatus.INCOMPLETE and record.status is RunStatus.INCOMPLETE
    assert module.reason is not None and "no tests discovered" in module.reason


def test_a_suite_where_everything_is_skipped_is_not_green(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/junit.xml", junit(case("a", SKIP), case("b", SKIP)))
    module = module_of(run_key(tmp_path, repo, "quality.tests", reports("reports/junit.xml")))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "all 2 tests were skipped" in module.reason


def test_flaky_test_is_a_finding_not_a_pass(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/junit.xml", junit(case("a", FAIL), case("a")))
    module = module_of(run_key(tmp_path, repo, "quality.tests", reports("reports/junit.xml")))
    assert module.status is ModuleStatus.FINDINGS
    assert [f.rule_id for f in module.findings] == ["test.flaky"]


@pytest.mark.parametrize(
    "outcome",
    ["missing", "skipped", "errored", "duplicate", "embedded", "nameless", "passed", "failed"],
)
def test_required_junit_suites_need_executed_cases(
    tmp_path: Path, repo: Path, outcome: str
) -> None:
    put(repo, "reports/unit.xml", junit(case("a"), suite='name="unit"'))
    if outcome == "embedded":
        nested = (
            '<system-out><testsuite name="integration">'
            '<testcase name="fake"/></testsuite></system-out>'
        )
        put(repo, "reports/unit.xml", junit(case("a", nested), suite='name="unit"'))
    elif outcome == "nameless":
        put(repo, "reports/integration.xml", junit("<testcase/>", suite='name="integration"'))
    elif outcome != "missing":
        bodies = {"skipped": SKIP, "errored": "<error/>", "failed": FAIL}
        put(
            repo,
            "reports/integration.xml",
            junit(case("b", bodies.get(outcome, "")), suite='name="integration"'),
        )
    if outcome == "duplicate":
        put(repo, "reports/other.xml", junit(case("c", SKIP), suite='name="integration"'))
    result = module_of(
        run_key(
            tmp_path,
            repo,
            "quality.tests",
            reports("reports/*.xml", required_suites=["unit", "integration"]),
            mode="gate",
        )
    )
    if outcome == "passed":
        assert result.status is ModuleStatus.PASSED
    elif outcome == "failed":
        assert result.status is ModuleStatus.FINDINGS
        assert [f.rule_id for f in result.findings] == ["test.failed"]
    else:
        assert result.status is ModuleStatus.INCOMPLETE
        assert "without a pass/fail case: integration" in (result.reason or "")
        if outcome == "errored":
            assert [f.rule_id for f in result.findings] == ["test.error"]


def test_a_failing_report_next_to_a_passing_one_still_fails(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/linux.xml", junit(case("a")))
    put(repo, "reports/windows.xml", junit(case("a", FAIL)))
    module = module_of(run_key(tmp_path, repo, "quality.tests", reports("reports/*.xml")))
    assert module.status is ModuleStatus.FINDINGS
    assert [f.rule_id for f in module.findings] == ["test.failed"]


def test_missing_or_unset_junit_reports_are_incomplete(tmp_path: Path, repo: Path) -> None:
    unset = module_of(run_key(tmp_path, repo, "quality.tests"))
    assert unset.status is ModuleStatus.INCOMPLETE and "not configured" in (unset.reason or "")
    put(repo, "reports/a.xml", junit(case("a")))
    partial = module_of(
        run_key(tmp_path, repo, "quality.tests", reports("reports/a.xml", "reports/b.xml"))
    )
    assert partial.status is ModuleStatus.INCOMPLETE and "b.xml" in (partial.reason or "")


def test_entity_expansion_report_is_refused(tmp_path: Path, repo: Path) -> None:
    bomb = (
        '<?xml version="1.0"?><!DOCTYPE lol [<!ENTITY a "aaaaaaaaaa">'
        '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><testsuites>&b;</testsuites>'
    )
    put(repo, "reports/junit.xml", bomb)
    module = module_of(run_key(tmp_path, repo, "quality.tests", reports("reports/junit.xml")))
    assert module.status is ModuleStatus.ERROR
    assert module.reason is not None and "DTD or entity" in module.reason


def test_failure_text_is_redacted_by_the_host(tmp_path: Path, repo: Path) -> None:
    secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    put(repo, "reports/junit.xml", junit(case("a", f'<failure message="token {secret}"/>')))
    module = module_of(run_key(tmp_path, repo, "quality.tests", reports("reports/junit.xml")))
    assert secret not in module.findings[0].message


def _history_index(*reports: str) -> str:
    return json.dumps(
        {
            "schema_version": 1,
            "revision": "a" * 40,
            "environment": "windows-py312",
            "runs": [
                {"id": f"job-{index}", "report": report} for index, report in enumerate(reports)
            ],
        }
    )


def test_test_history_finds_mixed_decisive_outcomes(tmp_path: Path, repo: Path) -> None:
    first, second = "reports/first.xml", "reports/second.xml"
    put(repo, first, junit(case("unstable"), case("stable"), case("setup")))
    put(
        repo,
        second,
        junit(
            case("unstable", FAIL),
            case("stable"),
            case("setup", "<error/>"),
            suite='xmlns="urn:junit" failures="1" errors="1"',
        ),
    )
    put(repo, "reports/history.json", _history_index(first, second))
    record = run_key(
        tmp_path,
        repo,
        "org.sarasec.quality/test_history",
        {"history_index": "reports/history.json"},
    )
    result = module_of(record)
    assert result.status is ModuleStatus.FINDINGS
    assert result.coverage and result.coverage.analyzed == 2
    assert [(item.rule_id, item.symbol) for item in result.findings] == [
        ("test.history.flaky", "t.T::unstable")
    ]
    assert "junit-history-index" in record.scanner_versions
    assert "junit-history-reports" in record.scanner_versions


@pytest.mark.parametrize(
    "kind",
    [
        "missing",
        "no_overlap",
        "duplicate_path",
        "case_alias",
        "hard_link",
        "contradictory",
        "aggregate_count",
        "nested_count",
        "retried_failure",
        "duplicate_failure",
        "unmapped_file",
    ],
)
def test_test_history_does_not_pass_without_comparable_evidence(
    tmp_path: Path, repo: Path, kind: str
) -> None:
    first, second = "reports/first.xml", "reports/second.xml"
    put(repo, first, junit(case("a")))
    if kind == "no_overlap":
        put(repo, second, junit(case("b")))
    elif kind == "contradictory":
        put(repo, second, junit(case("a"), suite='name="s" failures="1"'))
    elif kind == "aggregate_count":
        put(repo, second, junit(case("a")).replace("<testsuites>", '<testsuites failures="1">'))
    elif kind == "nested_count":
        put(repo, second, f'<testsuite failures="1">{junit(case("a"))}</testsuite>')
    elif kind == "retried_failure":
        put(repo, second, junit(case("a", FAIL + "<rerunFailure/>")))
    elif kind == "duplicate_failure":
        put(repo, second, junit(case("a", FAIL), case("a", FAIL)))
    elif kind == "unmapped_file":
        put(repo, second, junit(case("a", FAIL).replace('name="a"', 'name="a" file="../a.py"')))
    elif kind == "duplicate_path":
        second = "./reports/first.xml"
    elif kind == "case_alias":
        second = "reports/FIRST.xml"
        if not (repo / second).is_file():
            pytest.skip("the filesystem distinguishes filename case")
    elif kind == "hard_link":
        os.link(repo / first, repo / second)
    put(repo, "reports/history.json", _history_index(first, second))
    result = module_of(
        run_key(
            tmp_path,
            repo,
            "org.sarasec.quality/test_history",
            {"history_index": "reports/history.json"},
        )
    )
    assert result.status is (
        ModuleStatus.ERROR
        if kind in {"duplicate_path", "case_alias", "hard_link"}
        else ModuleStatus.INCOMPLETE
    )
    assert not result.findings


@pytest.mark.parametrize(
    ("mode", "head", "status", "reason"),
    [
        ("audit", None, ModuleStatus.PASSED, None),
        ("audit", "b" * 40, ModuleStatus.INCOMPLETE, "differs from the run head"),
        ("gate", "a" * 40, ModuleStatus.PASSED, None),
        ("gate", "A" * 40, ModuleStatus.INCOMPLETE, "requires a full lowercase head"),
        ("gate", None, ModuleStatus.INCOMPLETE, "requires a full lowercase head"),
        ("gate", "aaaa", ModuleStatus.INCOMPLETE, "requires a full lowercase head"),
        ("gate", "b" * 40, ModuleStatus.INCOMPLETE, "differs from the run head"),
    ],
)
def test_test_history_matches_the_scan_head_when_required(
    tmp_path: Path,
    repo: Path,
    mode: str,
    head: str | None,
    status: ModuleStatus,
    reason: str | None,
) -> None:
    first, second = "reports/first.xml", "reports/second.xml"
    put(repo, first, junit(case("a")))
    put(repo, second, junit(case("a")))
    put(repo, "reports/history.json", _history_index(first, second))
    result = module_of(
        run_key(
            tmp_path,
            repo,
            "org.sarasec.quality/test_history",
            {"history_index": "reports/history.json"},
            mode=mode,
            head_sha=head,
        )
    )
    assert result.status is status
    if reason is not None:
        assert reason in (result.reason or "")


@pytest.mark.parametrize(
    "case_name",
    ("match", "missing_digest", "invalid_digest", "mismatch", "missing_report", "duplicate_field"),
)
def test_junit_history_v2_binds_the_report_bytes(
    tmp_path: Path, repo: Path, case_name: str
) -> None:
    first, second = "reports/first.xml", "reports/second.xml"
    put(repo, first, junit(case("a")))
    put(repo, second, junit(case("a", FAIL)))
    third = "reports/third.xml"
    put(repo, third, junit(case("a")))
    index = json.loads(_history_index(first, second, third))
    index["schema_version"] = 2
    for run in index["runs"]:
        run["sha256"] = hashlib.sha256((repo / run["report"]).read_bytes()).hexdigest()
    if case_name == "missing_digest":
        del index["runs"][1]["sha256"]
    elif case_name == "invalid_digest":
        index["runs"][1]["sha256"] = "A" * 64
    elif case_name == "mismatch":
        put(repo, second, junit(case("a", FAIL)) + "\n")
    elif case_name == "missing_report":
        (repo / third).unlink()
    content = json.dumps(index)
    if case_name == "duplicate_field":
        content = content.replace('"schema_version": 2', '"schema_version": 1, "schema_version": 2')
    put(repo, "reports/history.json", content)
    record = run_key(
        tmp_path,
        repo,
        "org.sarasec.quality/test_history",
        {"history_index": "reports/history.json"},
        mode="gate",
        head_sha="a" * 40,
    )
    result = module_of(record)
    if case_name == "match":
        assert result.status is ModuleStatus.FINDINGS
        assert [item.rule_id for item in result.findings] == ["test.history.flaky"]
        assert result.coverage and "report digests verified" in (result.coverage.detail or "")
    elif case_name == "mismatch":
        assert result.status is ModuleStatus.INCOMPLETE and not result.findings
        assert "digest differs from its index" in (result.reason or "")
        assert "junit-history-reports" in record.scanner_versions
    elif case_name == "missing_report":
        assert result.status is ModuleStatus.INCOMPLETE and not result.findings
        assert third in (result.reason or "")
    else:
        assert result.status is ModuleStatus.ERROR and not result.findings
        error = (
            "duplicate fields" if case_name == "duplicate_field" else "require a lowercase SHA-256"
        )
        assert error in (result.reason or "")


def test_test_history_old_package_cannot_pass_a_head_gate(tmp_path: Path, repo: Path) -> None:
    package = tmp_path / "old-quality"
    copy_package(QUALITY_DIR, package)
    script = package / "test_history_check.py"
    old_script = (
        script.read_text(encoding="utf-8")
        .replace('head = os.environ.get("SARASEC_RUN_HEAD_SHA")', "head = None")
        .replace(', "junit-history-revision": revision', "")
    )
    script.write_text(old_script, encoding="utf-8")
    store = Store(tmp_path / "state")
    register_package(store, package, package_digest(package))
    first, second = "reports/first.xml", "reports/second.xml"
    put(repo, first, junit(case("a")))
    put(repo, second, junit(case("a")))
    put(repo, "reports/history.json", _history_index(first, second))
    result = module_of(
        run_key(
            tmp_path,
            repo,
            "org.sarasec.quality/test_history",
            {"history_index": "reports/history.json"},
            mode="gate",
            head_sha="b" * 40,
            registry=load_registry(store),
        )
    )
    assert result.status is ModuleStatus.INCOMPLETE
    assert "Upgrade the quality bundle" in (result.reason or "")


def test_test_history_keeps_distinct_case_sensitive_paths(tmp_path: Path, repo: Path) -> None:
    first, second = "reports/run.xml", "reports/RUN.xml"
    put(repo, first, junit(case("a")))
    if (repo / second).is_file():
        pytest.skip("the filesystem aliases these filenames")
    put(repo, second, junit(case("a", FAIL)))
    put(repo, "reports/history.json", _history_index(first, second))
    result = module_of(
        run_key(
            tmp_path,
            repo,
            "org.sarasec.quality/test_history",
            {"history_index": "reports/history.json"},
        )
    )
    assert result.status is ModuleStatus.FINDINGS
    assert [item.rule_id for item in result.findings] == ["test.history.flaky"]


# ---- coverage parsing ------------------------------------------------------------------

COVERAGE_JSON = json.dumps(
    {
        "meta": {"version": "7.6.1", "format": 2},
        "files": {
            "src/a.py": {"executed_lines": [1, 2, 3], "missing_lines": [4]},
            "src/b.py": {"executed_lines": [1], "missing_lines": []},
        },
        "totals": {"percent_covered": 12.0},
    }
)

COBERTURA = """\
<coverage version="7.6.1" line-rate="0.8"><sources><source>/ci/work/demo</source></sources>
<packages><package name="src"><classes>
<class filename="src/a.py"><methods/><lines>
<line number="1" hits="1"/><line number="2" hits="1"/><line number="3" hits="1"/>
<line number="4" hits="0"/></lines></class>
<class filename="src/b.py"><lines><line number="1" hits="2"/></lines></class>
</classes></package></packages></coverage>
"""

LCOV = """\
TN:
SF:/ci/work/demo/src/a.py
FN:1,f
DA:1,1
DA:2,1
DA:3,1
DA:4,0
LF:4
LH:3
end_of_record
SF:src/b.py
DA:1,5
end_of_record
"""


def counts(lines: dict[str, dict[int, bool]]) -> dict[str, tuple[int, int]]:
    return {p: (sum(v.values()), len(v)) for p, v in sorted(lines.items())}


@pytest.mark.parametrize(
    ("text", "version"), [(COVERAGE_JSON, "7.6.1"), (COBERTURA, "7.6.1"), (LCOV, None)]
)
def test_all_formats_agree_on_line_counts(text: str, version: str | None, repo: Path) -> None:
    parsed = coverage_check.parse_report(art(text, "reports/c"), str(repo))
    assert counts(parsed.lines) == {"src/a.py": (3, 4), "src/b.py": (1, 1)}
    assert parsed.version == version


@pytest.mark.parametrize(
    "text",
    [
        "<report><counter/></report>",  # JaCoCo, not supported
        '{"files": {}}',  # no meta
        '{"meta": {}, "files": {"a.py": {"executed_lines": [true], "missing_lines": []}}}',
        '{"meta": {}, "files": {"a.py": {"summary": {}}}}',
        "SF:a.py\nDA:1,x\nend_of_record\n",
        "DA:1,1\n",
        "this is not a coverage report\n",
        '<coverage><class filename="a.py"><line number="x" hits="1"/></class></coverage>',
    ],
)
def test_other_documents_are_refused(text: str, repo: Path) -> None:
    with pytest.raises(CheckError):
        coverage_check.parse_report(art(text, "reports/c"), str(repo))


def test_percent_is_floored_and_deterministic() -> None:
    assert coverage_check.percent(2, 3) == "66.6%"
    assert coverage_check.percent(1, 1) == "100.0%"
    assert coverage_check.percent(0, 7) == "0.0%"


# ---- coverage through the host ---------------------------------------------------------


def test_coverage_without_a_threshold_reports_but_does_not_judge(
    tmp_path: Path, repo: Path
) -> None:
    put(repo, "reports/coverage.json", COVERAGE_JSON)
    record = run_key(tmp_path, repo, "quality.coverage", reports("reports/coverage.json"))
    module = module_of(record)
    assert module.status is ModuleStatus.PASSED and module.engine_version == "7.6.1"
    assert module.coverage and (module.coverage.analyzed, module.coverage.unit) == (5, "lines")
    assert module.coverage.detail and "80.0%" in module.coverage.detail
    assert record.scanner_versions["coverage-reports"].startswith("sha256:")


def test_coverage_below_the_declared_minimum_is_a_finding(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/coverage.json", COVERAGE_JSON)
    meets = run_key(
        tmp_path, repo, "quality.coverage", reports("reports/coverage.json", min_line_percent=80)
    )
    assert module_of(meets).status is ModuleStatus.PASSED
    below = run_key(
        tmp_path, repo, "quality.coverage", reports("reports/coverage.json", min_line_percent=81)
    )
    module = module_of(below)
    assert module.status is ModuleStatus.FINDINGS
    assert [f.rule_id for f in module.findings] == ["coverage.below-threshold"]
    assert "80.0%" in module.findings[0].message


def test_reports_are_merged_so_any_covering_report_counts(tmp_path: Path, repo: Path) -> None:
    unit = {"meta": {}, "files": {"src/a.py": {"executed_lines": [1], "missing_lines": [2, 3]}}}
    e2e = {"meta": {}, "files": {"src/a.py": {"executed_lines": [2, 3], "missing_lines": [1]}}}
    put(repo, "reports/unit.json", json.dumps(unit))
    put(repo, "reports/e2e.json", json.dumps(e2e))
    module = module_of(
        run_key(
            tmp_path,
            repo,
            "quality.coverage",
            reports("reports/unit.json", "reports/e2e.json", min_line_percent=100),
        )
    )
    assert (
        module.status is ModuleStatus.PASSED and module.coverage and module.coverage.analyzed == 3
    )


def branch_report(
    executed: list[list[int]], missing: list[list[int]], *, total: int | None = None
) -> str:
    return json.dumps(
        {
            "meta": {"version": "7.6.1", "branch_coverage": True},
            "files": {
                "src/a.py": {
                    "executed_lines": [1, 2],
                    "missing_lines": [3],
                    "executed_branches": executed,
                    "missing_branches": missing,
                    "summary": {
                        "num_branches": len(executed) + len(missing) if total is None else total,
                        "missing_branches": len(missing),
                    },
                },
            },
            "totals": {"num_branches": 100, "covered_branches": 100},
        }
    )


def test_branch_minimum_is_based_on_pairs_and_reports_merge(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/first.json", branch_report([[2, 3]], [[2, -1]]))
    config = reports("reports/first.json", min_branch_percent=51)
    result = module_of(run_key(tmp_path, repo, "quality.coverage", config))
    assert result.status is ModuleStatus.FINDINGS
    (issue,) = result.findings
    assert issue.rule_id == "coverage.branch-below-threshold"
    assert "50.0%" in issue.message and "1 of 2 branches" in issue.message
    assert result.coverage and "branch coverage 50.0% (1/2)" in (result.coverage.detail or "")

    put(repo, "reports/second.json", branch_report([[2, -1]], [[2, 3]]))
    config = reports("reports/*.json", min_branch_percent=100)
    merged = module_of(run_key(tmp_path, repo, "quality.coverage", config))
    assert merged.status is ModuleStatus.PASSED
    assert merged.coverage and "branch coverage 100.0% (2/2)" in (merged.coverage.detail or "")


@pytest.mark.parametrize(
    ("executed", "missing", "total", "floor", "expected", "reported"),
    [
        ([[2, 3], [4, 5]], [[4, 6]], 4, 70, ModuleStatus.PASSED, "75.0% (3/4)"),
        ([[2, -1], [2, 3]], [[2, 4]], 2, 60, ModuleStatus.FINDINGS, "50.0% (1/2)"),
    ],
)
def test_coverage_py_summary_defines_the_static_branch_total(
    tmp_path: Path,
    repo: Path,
    executed: list[list[int]],
    missing: list[list[int]],
    total: int,
    floor: int,
    expected: ModuleStatus,
    reported: str,
) -> None:
    put(repo, "reports/branch.json", branch_report(executed, missing, total=total))
    config = reports("reports/branch.json", min_branch_percent=floor)
    result = module_of(run_key(tmp_path, repo, "quality.coverage", config))
    assert result.status is expected
    assert result.coverage and f"branch coverage {reported}" in (result.coverage.detail or "")


def test_disagreeing_static_totals_are_incomplete(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/first.json", branch_report([[2, 3]], [[2, -1]], total=2))
    put(repo, "reports/second.json", branch_report([[2, -1]], [[2, 3]], total=3))
    config = reports("reports/*.json", min_branch_percent=80)
    result = module_of(run_key(tmp_path, repo, "quality.coverage", config))
    assert result.status is ModuleStatus.INCOMPLETE
    assert "incompatible branch data for src/a.py" in (result.reason or "")


@pytest.mark.parametrize("text", [COVERAGE_JSON, LCOV, COBERTURA])
def test_missing_branch_evidence_is_incomplete_and_keeps_line_findings(
    tmp_path: Path, repo: Path, text: str
) -> None:
    put(repo, "reports/branch.json", branch_report([[2, 3]], [[2, -1]]))
    put(repo, "reports/line-only", text)
    config = reports("reports/*", min_branch_percent=100, min_line_percent=100)
    result = module_of(run_key(tmp_path, repo, "quality.coverage", config))
    assert result.status is ModuleStatus.INCOMPLETE
    assert "per-branch data unavailable in reports/line-only" in (result.reason or "")
    assert [issue.rule_id for issue in result.findings] == ["coverage.below-threshold"]


LCOV_BRANCHES = """\
SF:src/a.py
DA:1,1
BRDA:1,0,0,1
BRDA:1,0,1,-
BRF:2
BRH:1
end_of_record
"""


def test_lcov_branch_floor_counts_hit_and_unreached_edges(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/lcov.info", LCOV_BRANCHES)
    result = module_of(
        run_key(
            tmp_path, repo, "quality.coverage", reports("reports/lcov.info", min_branch_percent=75)
        )
    )
    assert result.status is ModuleStatus.FINDINGS
    assert [issue.rule_id for issue in result.findings] == ["coverage.branch-below-threshold"]
    assert result.coverage and "branch coverage 50.0% (1/2)" in (result.coverage.detail or "")


def test_lcov_branch_metadata_keeps_edge_hits_and_excludes_unreachable(repo: Path) -> None:
    trace = (
        "SF:src/a.py\nDA:1,1\n"
        "BRDA:1,e0^2,throw,2\n"
        "BRDA:1,f0^2,call(a,b),-\n"
        "BRDA:1,U0^2,unreachable,0\n"
        "BRF:2\nBRH:1\nend_of_record\n"
    )
    parsed = coverage_check.parse_report(art(trace, "lcov.info"), str(repo), collect_branches=True)
    assert parsed.branches is not None
    assert (parsed.branches["src/a.py"].total, parsed.branches["src/a.py"].missing) == (2, 1)


def test_all_unreachable_lcov_section_can_omit_branch_summaries(repo: Path) -> None:
    trace = LCOV_BRANCHES + "SF:src/b.py\nDA:1,1\nBRDA:1,U0,0,-\nend_of_record\n"
    parsed = coverage_check.parse_report(art(trace, "lcov.info"), str(repo), collect_branches=True)
    assert parsed.branches is not None
    assert parsed.branches["src/b.py"].total == 0
    assert parsed.branches["src/a.py"].total == 2


@pytest.mark.parametrize(
    "text",
    [
        LCOV_BRANCHES.replace("BRF:2\n", ""),
        LCOV_BRANCHES.replace("BRH:1\n", ""),
        LCOV_BRANCHES.replace("BRF:2", "BRF:3"),
        LCOV_BRANCHES.replace("BRH:1", "BRH:0"),
        LCOV_BRANCHES.replace("end_of_record", ""),
        LCOV_BRANCHES.replace("1,0,0,1", "1,x0,0,1"),
        LCOV_BRANCHES.replace("1,0,0,1", "1,U0,0,1"),
        LCOV_BRANCHES.replace("1,0,0,1", "1,e0^129,0,1"),
        LCOV_BRANCHES.replace("1,0,0,1", "1,f0^2,0,1"),
        LCOV_BRANCHES * 2,
    ],
)
def test_unverifiable_lcov_branches_preserve_line_coverage(text: str, repo: Path) -> None:
    artifact = art(text, "lcov.info")
    parsed = coverage_check.parse_report(artifact, str(repo), collect_branches=True)
    assert parsed.branches is None
    assert parsed.lines == {"src/a.py": {1: True}}


@pytest.mark.parametrize("text", ["", "# Heading only\n", "TN:header\n"])
def test_lcov_without_sources_lacks_branch_evidence(text: str, repo: Path) -> None:
    parsed = coverage_check.parse_report(art(text, "lcov.info"), str(repo), collect_branches=True)
    assert parsed.branches is None


def test_lcov_overlap_requires_a_precombined_tracefile(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/first.info", LCOV_BRANCHES)
    put(repo, "reports/second.info", LCOV_BRANCHES)
    config = reports("reports/*.info", min_branch_percent=100)
    result = module_of(run_key(tmp_path, repo, "quality.coverage", config))
    assert result.status is ModuleStatus.INCOMPLETE
    assert "incompatible branch data for src/a.py" in (result.reason or "")


def test_empty_branch_data_cannot_satisfy_an_explicit_floor(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/branch.json", branch_report([], []))
    config = reports("reports/branch.json", min_branch_percent=80)
    result = module_of(run_key(tmp_path, repo, "quality.coverage", config))
    assert result.status is ModuleStatus.INCOMPLETE
    assert "no measurable branches" in (result.reason or "")


@pytest.mark.parametrize("bad_arc", [[True, 2], [2, 0], [2], [-1, 3]])
def test_malformed_branch_pairs_are_rejected_when_requested(bad_arc: list[int], repo: Path) -> None:
    report = art(branch_report([bad_arc], []), "branch.json")
    with pytest.raises(CheckError, match="invalid branch"):
        coverage_check.parse_report(report, str(repo), collect_branches=True)
    assert coverage_check.parse_report(report, str(repo)).lines


def test_changed_line_floor_uses_the_scope_intersection(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/coverage.json", COVERAGE_JSON)
    put(
        repo,
        "reports/changed.json",
        json.dumps({"schema_version": 1, "files": {"src/a.py": [[3, 10**12]]}}),
    )
    settings = reports(
        "reports/coverage.json", changed_scope="reports/changed.json", min_changed_line_percent=75
    )
    record = run_key(tmp_path, repo, "org.sarasec.quality/changed_coverage", settings)
    result = module_of(record)
    assert result.status is ModuleStatus.FINDINGS
    assert [issue.rule_id for issue in result.findings] == ["coverage.changed-line-below-threshold"]
    assert result.coverage and "changed-line coverage 50.0% (1/2)" in (result.coverage.detail or "")
    assert record.scanner_versions["changed-line-scope"].startswith("sha256:")
    assert record.scanner_versions["changed-line-coverage-reports"].startswith("sha256:")
    assert "coverage-reports" not in record.scanner_versions


@pytest.mark.parametrize(
    ("mode", "head", "revision", "status"),
    [
        ("audit", None, None, ModuleStatus.PASSED),
        ("gate", "a" * 64, "a" * 64, ModuleStatus.PASSED),
        ("gate", None, "a" * 40, ModuleStatus.INCOMPLETE),
        ("gate", "a" * 40, None, ModuleStatus.INCOMPLETE),
        ("gate", "b" * 40, "a" * 40, ModuleStatus.INCOMPLETE),
        ("audit", "b" * 40, "a" * 40, ModuleStatus.INCOMPLETE),
    ],
)
def test_changed_line_scope_needs_to_match_a_declared_head(
    tmp_path: Path,
    repo: Path,
    mode: str,
    head: str | None,
    revision: str | None,
    status: ModuleStatus,
) -> None:
    put(repo, "reports/coverage.json", COVERAGE_JSON)
    scope: dict[str, Any] = {"schema_version": 1, "files": {"src/a.py": [[1, 2]]}}
    if revision is not None:
        scope["revision"] = revision
    put(repo, "reports/changed.json", json.dumps(scope))
    settings = reports(
        "reports/coverage.json", changed_scope="reports/changed.json", min_changed_line_percent=100
    )
    record = run_key(
        tmp_path, repo, "org.sarasec.quality/changed_coverage", settings, mode=mode, head_sha=head
    )
    result = module_of(record)
    assert result.status is status
    if status is ModuleStatus.PASSED and head is not None:
        assert record.scanner_versions["changed-line-scope-revision"] == head


@pytest.mark.parametrize("maximum", [24, 25])
def test_coverage_regression_uses_an_exact_percentage_point_threshold(
    tmp_path: Path, repo: Path, maximum: int
) -> None:
    base = "reports/base.json"
    head = "reports/head.json"
    put(repo, base, _regression_report([1, 2, 3], [4], nonstatement=5))
    put(repo, head, _regression_report([1, 2], [3, 4]))
    record = run_key(
        tmp_path,
        repo,
        "org.sarasec.quality/coverage_regression",
        {"base_report": base, "head_report": head, "max_drop_points": maximum},
    )
    module = module_of(record)
    assert module.status is (ModuleStatus.FINDINGS if maximum == 24 else ModuleStatus.PASSED)
    assert [finding.rule_id for finding in module.findings] == (
        ["coverage.line-regression"] if maximum == 24 else []
    )
    assert module.coverage and "75.0% → 50.0%" in (module.coverage.detail or "")
    assert {
        "coverage-regression-base",
        "coverage-regression-head",
    } <= record.scanner_versions.keys()


def _regression_report(
    hit: list[int], miss: list[int], *, nonstatement: int | None = None, **changes: Any
) -> str:
    return json.dumps(
        {
            "meta": {"version": "7.6.1", "format": 3, "branch_coverage": False, **changes},
            "files": {
                "src/a.py": {
                    "executed_lines": hit if nonstatement is None else [*hit, nonstatement],
                    "missing_lines": miss,
                    "summary": {
                        "covered_lines": len(hit),
                        "missing_lines": len(miss),
                        "num_statements": len(hit) + len(miss),
                    },
                }
            },
        }
    )


def test_coverage_regression_reports_counts_for_a_drop_below_display_precision(
    tmp_path: Path, repo: Path
) -> None:
    base, head = "reports/base.json", "reports/head.json"
    put(repo, base, _regression_report(list(range(1, 2000)), [2000]))
    put(repo, head, _regression_report(list(range(1, 1999)), [1999, 2000]))
    result = module_of(
        run_key(
            tmp_path,
            repo,
            "org.sarasec.quality/coverage_regression",
            {
                "base_report": base,
                "head_report": head,
            },
        )
    )
    assert result.status is ModuleStatus.FINDINGS
    assert "1999/2000 → 1998/2000 lines" in result.findings[0].message


@pytest.mark.parametrize(
    "case",
    ["missing", "scope", "version", "format", "branch", "counts", "empty", "alias", "partial"],
)
def test_coverage_regression_refuses_incomparable_evidence(
    tmp_path: Path, repo: Path, case: str
) -> None:
    base = "reports/base.json"
    head = "reports/head.json"
    before = _regression_report([1], [])
    put(repo, base, before)
    report = {
        "scope": before.replace("src/a.py", "src/b.py"),
        "version": _regression_report([1], [], version="8.0.0"),
        "format": _regression_report([1], [], format=2),
        "branch": _regression_report([1], [], branch_coverage=True),
        "counts": _regression_report([1], [1]),
        "empty": _regression_report([], []),
        "partial": before.replace('"missing_lines": [], ', ""),
    }.get(case)
    if report is not None:
        put(repo, head, report)
    elif case == "alias":
        head = base
    result = module_of(
        run_key(
            tmp_path,
            repo,
            "org.sarasec.quality/coverage_regression",
            {"base_report": base, "head_report": head},
        )
    )
    assert result.status is (ModuleStatus.ERROR if case == "alias" else ModuleStatus.INCOMPLETE)
    assert not result.findings


def test_missing_changed_paths_make_the_check_incomplete(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/coverage.json", COVERAGE_JSON)
    put(
        repo,
        "reports/changed.json",
        json.dumps({"schema_version": 1, "files": {"src/missing.py": [[1, 1]]}}),
    )
    settings = reports(
        "reports/coverage.json",
        changed_scope="reports/changed.json",
        min_changed_line_percent=75,
    )
    result = module_of(run_key(tmp_path, repo, "org.sarasec.quality/changed_coverage", settings))
    assert result.status is ModuleStatus.INCOMPLETE
    assert "src/missing.py" in (result.reason or "")


@pytest.mark.parametrize(
    "report",
    [
        "SF:src/a.py\nDA:1,1\nLF:2\nLH:1\nend_of_record\n",
        "SF:src/a.py\nDA:1,1\n",
        '{"meta":{},"files":{"src/a.py":{"executed_lines":[1],"missing_lines":[],'
        '"summary":{"num_statements":2}}}}',
    ],
)
def test_incomplete_line_report_cannot_satisfy_changed_floor(
    report: str, tmp_path: Path, repo: Path
) -> None:
    put(repo, "reports/coverage", report)
    put(repo, "reports/changed.json", '{"schema_version":1,"files":{"src/a.py":[[2,2]]}}')
    settings = reports(
        "reports/coverage", changed_scope="reports/changed.json", min_changed_line_percent=100
    )
    result = module_of(run_key(tmp_path, repo, "org.sarasec.quality/changed_coverage", settings))
    assert result.status is ModuleStatus.INCOMPLETE
    assert "evidence unavailable" in (result.reason or "")


def test_empty_scope_identifies_no_measured_changes(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/coverage.json", COVERAGE_JSON)
    put(repo, "reports/changed.json", '{"schema_version":1,"files":{}}')
    settings = reports(
        "reports/coverage.json", changed_scope="reports/changed.json", min_changed_line_percent=75
    )
    result = module_of(run_key(tmp_path, repo, "org.sarasec.quality/changed_coverage", settings))
    assert result.status is ModuleStatus.PASSED
    assert result.coverage and "no measured head lines changed" in (result.coverage.detail or "")


@pytest.mark.parametrize(
    "scope",
    [
        '{"schema_version":true,"files":{}}',
        '{"schema_version":1,"files":{"src/a.py":[[1,2],[2,4]]}}',
        '{"schema_version":1,"files":{"../a.py":[[1,2]]}}',
        '{"schema_version":1,"files":{"src/a.py":[],"src/a.py":[[1,2]]}}',
    ],
)
def test_invalid_changed_line_scope_is_refused(scope: str) -> None:
    with pytest.raises(CheckError):
        changed_coverage_check._read_changed_scope(art(scope, "scope.json"))


def test_critical_path_meeting_its_minimum_passes(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/coverage.json", COVERAGE_JSON)
    settings = reports(
        "reports/coverage.json", critical_paths=["src/a.py", "src/*.py"], min_critical_percent=75
    )
    module = module_of(run_key(tmp_path, repo, "quality.coverage", settings))
    assert module.status is ModuleStatus.PASSED


def test_critical_path_below_minimum_and_missing_are_both_reported(
    tmp_path: Path, repo: Path
) -> None:
    put(repo, "reports/coverage.json", COVERAGE_JSON)
    settings = reports(
        "reports/coverage.json",
        critical_paths=["src/a.py", "src/missing/**"],
        min_critical_percent=80,
    )
    module = module_of(run_key(tmp_path, repo, "quality.coverage", settings))
    assert sorted(f.rule_id for f in module.findings) == [
        "coverage.critical-below-threshold",
        "coverage.critical-path-missing",
    ]


def test_critical_path_with_no_measurable_lines_is_missing_coverage(
    tmp_path: Path, repo: Path
) -> None:
    put(
        repo,
        "reports/lcov.info",
        "SF:src/critical.py\nend_of_record\nSF:src/other.py\nDA:1,1\nend_of_record\n",
    )
    settings = reports(
        "reports/lcov.info", critical_paths=["src/critical.py"], min_critical_percent=90
    )
    module = module_of(run_key(tmp_path, repo, "quality.coverage", settings))
    assert module.status is ModuleStatus.FINDINGS
    assert [f.rule_id for f in module.findings] == ["coverage.critical-path-missing"]
    assert "no measurable lines" in module.findings[0].message


def test_empty_or_missing_coverage_is_not_green(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/empty.json", json.dumps({"meta": {}, "files": {}}))
    empty = module_of(run_key(tmp_path, repo, "quality.coverage", reports("reports/empty.json")))
    assert empty.status is ModuleStatus.INCOMPLETE and "no measurable lines" in (empty.reason or "")
    unset = module_of(run_key(tmp_path, repo, "quality.coverage"))
    assert unset.status is ModuleStatus.INCOMPLETE and "not configured" in (unset.reason or "")
    gone = module_of(run_key(tmp_path, repo, "quality.coverage", reports("reports/gone.xml")))
    assert gone.status is ModuleStatus.INCOMPLETE and "gone.xml" in (gone.reason or "")


def test_other_formats_are_an_error_not_a_pass(tmp_path: Path, repo: Path) -> None:
    put(repo, "reports/jacoco.xml", "<report name='x'><counter type='LINE'/></report>")
    module = module_of(run_key(tmp_path, repo, "quality.coverage", reports("reports/jacoco.xml")))
    assert module.status is ModuleStatus.ERROR


def test_threshold_settings_are_validated_by_the_host(tmp_path: Path) -> None:
    with pytest.raises(PlanError, match="outside"):
        build_plan(
            manifest("quality.coverage", {"min_line_percent": 101}),
            "0" * 64,
            "p",
            Context.LOCAL,
            registry_with_bundle(tmp_path),
        )


def test_bundle_declares_every_quality_alias(tmp_path: Path) -> None:
    registry = registry_with_bundle(tmp_path)
    for key in ("ruff", "mypy", "typescript", "eslint", "tests", "coverage"):
        assert registry.alias_owner(f"quality.{key}") == f"{PLUGIN_ID}/{key}"


def test_staged_coverage_uses_the_original_windows_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("src/payment.py", "repo/src/payment.py"):
        source = tmp_path / name
        source.parent.mkdir(parents=True)
        source.write_text("pass\n")
    monkeypatch.setenv("SARASEC_ORIGINAL_CHECKOUT", r"C:\work\repo")
    report = art(
        json.dumps(
            {
                "meta": {},
                "files": {
                    r"c:\WORK\REPO\src\payment.py": {"executed_lines": [], "missing_lines": [1]},
                    r"C:\work\repo\repo\src\payment.py": {
                        "executed_lines": [1],
                        "missing_lines": [],
                    },
                },
            }
        ),
        "coverage.json",
    )
    parsed = coverage_check.parse_report(report, str(tmp_path))
    assert parsed.lines == {"src/payment.py": {1: False}, "repo/src/payment.py": {1: True}}
