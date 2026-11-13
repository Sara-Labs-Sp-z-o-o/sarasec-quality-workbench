"""Default quality bundle: performance budgets from Lighthouse and benchmark reports."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import performance_budget_check as check
import pytest
from _bundle import CheckError
from bundle_support import PLUGIN_ID, manifest, module_of, run_key
from policy_support import sealed

from sarasec.findings.models import ModuleStatus, RunStatus
from sarasec.policy.engine import evaluate

POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)
KEY = "quality.performance_budget"
LCP = "largest-contentful-paint"


def lighthouse(
    lcp: float | None = 2000,
    score: float | None = 0.95,
    form: str = "mobile",
    throttling: str = "simulate",
    version: str = "12.3.0",
    url: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    audit: dict[str, Any] = {"id": LCP, "numericUnit": "millisecond"}
    if lcp is not None:
        audit["numericValue"] = lcp
    body: dict[str, Any] = {
        "lighthouseVersion": version,
        "audits": {
            LCP: audit,
            "total-byte-weight": {"numericValue": 1500000, "numericUnit": "byte"},
            "cumulative-layout-shift": {"numericValue": 0.05, "numericUnit": "unitless"},
        },
        "categories": {"performance": {"score": score}},
        "configSettings": {"formFactor": form, "throttlingMethod": throttling},
    }
    if url is not None:
        body["finalUrl"] = url
    body.update(extra)
    return body


def benchmark(
    median: float = 0.001,
    rounds: int = 100,
    iqr: float = 0.0001,
    node: str = "ci-runner-1",
    name: str = "tests/test_a.py::test_parse",
) -> dict[str, Any]:
    return {
        "machine_info": {
            "node": node,
            "system": "Linux",
            "machine": "x86_64",
            "processor": "x86_64",
            "python_implementation": "CPython",
            "python_version": "3.12.4",
        },
        "benchmarks": [
            {"fullname": name, "stats": {"median": median, "rounds": rounds, "iqr": iqr}}
        ],
    }


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "reports").mkdir(parents=True)
    return r


def write(repo: Path, name: str, body: dict[str, Any]) -> None:
    (repo / "reports" / name).write_text(json.dumps(body), encoding="utf-8")


def settings(*budgets: str, **extra: Any) -> dict[str, Any]:
    return {"reports": ["reports/*.json"], "budgets": list(budgets), "min_samples": 1, **extra}


# ---- budgets ---------------------------------------------------------------------------


def test_budgets_are_parsed_with_their_direction_and_limit() -> None:
    budgets = check.parse_budgets(
        [f"{LCP} <= 2500", "performance-score>=90", "bench:a::b[1] <= 0.5"]
    )
    assert [(b.metric, b.op, b.limit) for b in budgets] == [
        (LCP, "<=", 2500.0),
        ("performance-score", ">=", 90.0),
        ("bench:a::b[1]", "<=", 0.5),
    ]


@pytest.mark.parametrize(
    "entry", ["", LCP, f"{LCP} < 2500", f"{LCP} <= fast", "<= 5", f"{LCP} <= -1"]
)
def test_a_malformed_budget_is_refused(entry: str) -> None:
    with pytest.raises(CheckError, match="invalid budget"):
        check.parse_budgets([entry])


def test_the_same_budget_twice_is_refused() -> None:
    with pytest.raises(CheckError, match="declared twice"):
        check.parse_budgets([f"{LCP} <= 1", f"{LCP} <= 2"])


@pytest.mark.parametrize(
    ("value", "op", "limit", "expected"),
    [
        (2600, "<=", 2500, "low"),
        (3200, "<=", 2500, "medium"),
        (5000, "<=", 2500, "high"),
        (7, "<=", 0, "high"),
        (85, ">=", 90, "low"),
        (60, ">=", 90, "medium"),
        (0, ">=", 90, "high"),
    ],
)
def test_severity_grows_with_the_excess(value: float, op: str, limit: float, expected: str) -> None:
    assert check.severity(value, check.Budget("m", op, limit)) == expected


# ---- through the host ------------------------------------------------------------------


@POSIX
def test_an_exceeded_budget_is_a_finding_with_coverage_and_provenance(
    tmp_path: Path, repo: Path
) -> None:
    write(repo, "lh.json", lighthouse(lcp=3200))
    record = run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500", "performance-score >= 90"))
    module = module_of(record)
    assert module.status is ModuleStatus.FINDINGS, module.reason
    (found,) = module.findings
    assert (found.rule_id, found.symbol, found.path) == (
        "budget/lighthouse",
        LCP,
        "<performance-reports>",
    )
    assert found.severity.value == "medium" and found.confidence.value == "medium"
    assert (
        "3200 millisecond (single sample)" in found.message and "2500 millisecond" in found.message
    )
    assert module.coverage and (module.coverage.analyzed, module.coverage.unit) == (2, "budgets")
    assert module.plugin and module.plugin.plugin_id == PLUGIN_ID
    assert record.scanner_versions["performance-reports"].startswith("sha256:")
    assert record.scanner_versions["performance-environments"].startswith("sha256:")
    assert record.status is RunStatus.PASSED


@POSIX
def test_budgets_that_hold_pass(tmp_path: Path, repo: Path) -> None:
    write(repo, "lh.json", lighthouse(lcp=2000))
    module = module_of(
        run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500", "performance-score >= 90"))
    )
    assert module.status is ModuleStatus.PASSED and not module.findings


@POSIX
def test_a_score_below_a_minimum_is_a_finding(tmp_path: Path, repo: Path) -> None:
    write(repo, "lh.json", lighthouse(score=0.62))
    (found,) = module_of(run_key(tmp_path, repo, KEY, settings("performance-score >= 90"))).findings
    assert found.symbol == "performance-score" and "is below the budget" in found.message
    assert "62 points" in found.message


@POSIX
def test_runs_are_reduced_to_their_median_so_one_outlier_does_not_fail_a_budget(
    tmp_path: Path, repo: Path
) -> None:
    for i, lcp in enumerate([2000, 6000, 2200]):
        write(repo, f"lh{i}.json", lighthouse(lcp=lcp))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500")))
    assert module.status is ModuleStatus.PASSED, module.reason


@POSIX
@pytest.mark.parametrize(
    ("values", "confidence"),
    [([3000, 3100, 2900], "high"), ([2600, 6000, 3000], "medium"), ([3000, 3100], "low")],
)
def test_confidence_reflects_the_sample_count_and_their_agreement(
    values: list[float], confidence: str, tmp_path: Path, repo: Path
) -> None:
    for i, lcp in enumerate(values):
        write(repo, f"lh{i}.json", lighthouse(lcp=lcp))
    (found,) = module_of(
        run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500", min_samples=3))
    ).findings
    assert found.confidence.value == confidence
    assert f"median of {len(values)} sample(s)" in found.message


@POSIX
def test_the_finding_identity_does_not_depend_on_the_measured_value(
    tmp_path: Path, repo: Path
) -> None:
    write(repo, "lh.json", lighthouse(lcp=3000))
    (first,) = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500"))).findings
    write(repo, "lh.json", lighthouse(lcp=3050))
    (second,) = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500"))).findings
    assert first.fingerprint == second.fingerprint and first.message != second.message


@POSIX
def test_reports_from_different_environments_are_not_mixed(tmp_path: Path, repo: Path) -> None:
    write(repo, "mobile.json", lighthouse(lcp=3000, form="mobile"))
    write(repo, "desktop.json", lighthouse(lcp=900, form="desktop"))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500")))
    assert module.status is ModuleStatus.INCOMPLETE and not module.findings
    assert module.reason is not None and "different environments" in module.reason
    assert module.coverage is None or module.coverage.analyzed == 0


@POSIX
def test_a_declared_form_factor_excludes_the_other_reports(tmp_path: Path, repo: Path) -> None:
    write(repo, "mobile.json", lighthouse(lcp=3000, form="mobile"))
    write(repo, "desktop.json", lighthouse(lcp=900, form="desktop"))
    module = module_of(
        run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500", form_factor="mobile"))
    )
    assert module.status is ModuleStatus.FINDINGS, module.reason
    assert module.coverage and "1 report(s) of another form factor excluded" in (
        module.coverage.detail or ""
    )


@POSIX
def test_a_budget_with_no_measurement_is_not_a_pass_and_other_findings_are_kept(
    tmp_path: Path, repo: Path
) -> None:
    write(repo, "lh.json", lighthouse(lcp=3100))
    module = module_of(
        run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500", "speed-index <= 3000"))
    )
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "speed-index: no measurement" in module.reason
    assert len(module.findings) == 1, "what was judged is still reported"


@POSIX
def test_an_audit_that_failed_to_measure_is_not_a_zero(tmp_path: Path, repo: Path) -> None:
    write(repo, "lh.json", lighthouse(lcp=None))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500")))
    assert module.status is ModuleStatus.INCOMPLETE and not module.findings


@POSIX
def test_nothing_declared_is_incomplete_and_no_threshold_is_invented(
    tmp_path: Path, repo: Path
) -> None:
    write(repo, "lh.json", lighthouse())
    no_budgets = module_of(run_key(tmp_path, repo, KEY, {"reports": ["reports/*.json"]}))
    assert no_budgets.status is ModuleStatus.INCOMPLETE
    assert no_budgets.reason is not None and "not configured" in no_budgets.reason
    no_reports = module_of(run_key(tmp_path, repo, KEY, {"budgets": [f"{LCP} <= 2500"]}))
    assert no_reports.status is ModuleStatus.INCOMPLETE


@POSIX
def test_a_missing_report_is_incomplete(tmp_path: Path, repo: Path) -> None:
    module = module_of(
        run_key(tmp_path, repo, KEY, {"reports": ["reports/gone.json"], "budgets": [f"{LCP} <= 1"]})
    )
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "no performance report found" in module.reason


@POSIX
def test_report_ingestion_off_is_incomplete(tmp_path: Path, repo: Path) -> None:
    write(repo, "lh.json", lighthouse())
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500"), ingest="off"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "ci_artifact_ingest is off" in module.reason


@POSIX
@pytest.mark.parametrize(
    "body",
    [
        {"unrelated": True},
        lighthouse(runtimeError={"code": "NO_FCP", "message": "x"}),
        {"lighthouseVersion": "12.0.0", "audits": {}},
        {"lighthouseVersion": "12.0.0", "audits": [], "configSettings": {"formFactor": "mobile"}},
        {"benchmarks": [{"fullname": "x"}]},
        {"benchmarks": [{"fullname": "x", "stats": {"median": 1, "rounds": 0}}]},
    ],
)
def test_a_report_of_the_wrong_shape_is_an_error(
    body: dict[str, Any], tmp_path: Path, repo: Path
) -> None:
    write(repo, "bad.json", body)
    module = module_of(run_key(tmp_path, repo, KEY, settings("bench:x <= 1", f"{LCP} <= 1")))
    assert module.status is ModuleStatus.ERROR


@POSIX
def test_an_invalid_budget_is_an_error(tmp_path: Path, repo: Path) -> None:
    write(repo, "lh.json", lighthouse())
    module = module_of(run_key(tmp_path, repo, KEY, settings("fast please")))
    assert module.status is ModuleStatus.ERROR
    assert module.reason is not None and "invalid budget" in module.reason


# ---- benchmarks ------------------------------------------------------------------------

BENCH = "bench:tests/test_a.py::test_parse"


@POSIX
def test_a_benchmark_over_budget_is_judged_by_its_median_and_rounds(
    tmp_path: Path, repo: Path
) -> None:
    write(repo, "bench.json", benchmark(median=0.0035, rounds=200, iqr=0.0002))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{BENCH} <= 0.002")))
    (found,) = module.findings
    assert found.rule_id == "budget/benchmark" and found.severity.value == "medium"
    assert found.confidence.value == "high"
    assert "0.0035 s (median of 200 sample(s))" in found.message


@POSIX
def test_a_benchmark_within_budget_passes(tmp_path: Path, repo: Path) -> None:
    write(repo, "bench.json", benchmark(median=0.0015))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{BENCH} <= 0.002")))
    assert module.status is ModuleStatus.PASSED, module.reason


@POSIX
def test_benchmarks_from_different_machines_are_not_compared(tmp_path: Path, repo: Path) -> None:
    laptop = benchmark(median=0.0035)
    laptop["machine_info"]["processor"] = "arm"
    laptop["machine_info"]["system"] = "Darwin"
    write(repo, "a.json", laptop)
    write(repo, "b.json", benchmark(median=0.0010))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{BENCH} <= 0.002")))
    assert module.status is ModuleStatus.INCOMPLETE and not module.findings
    assert module.reason is not None and "different environments" in module.reason


@POSIX
def test_a_benchmark_report_without_machine_information_is_not_mixed_with_another(
    tmp_path: Path, repo: Path
) -> None:
    anonymous = benchmark(median=0.0035)
    del anonymous["machine_info"]
    write(repo, "a.json", anonymous)
    write(repo, "b.json", benchmark(median=0.0010))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{BENCH} <= 0.002")))
    assert module.status is ModuleStatus.INCOMPLETE


@POSIX
def test_lighthouse_and_benchmark_reports_can_share_one_run(tmp_path: Path, repo: Path) -> None:
    write(repo, "lh.json", lighthouse(lcp=2000))
    write(repo, "bench.json", benchmark(median=0.0035))
    module = module_of(
        run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500", f"{BENCH} <= 0.002"))
    )
    assert [f.rule_id for f in module.findings] == ["budget/benchmark"]
    assert module.coverage and module.coverage.analyzed == 2


# ---- review findings ---------------------------------------------------------------------


@POSIX
def test_the_finding_identity_does_not_depend_on_the_name_of_the_report(
    tmp_path: Path, repo: Path
) -> None:
    write(repo, "lh-2026-11-13.json", lighthouse(lcp=3200))
    (first,) = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500"))).findings
    (repo / "reports" / "lh-2026-11-13.json").unlink()
    write(repo, "lh-2026-11-14.json", lighthouse(lcp=3200))
    (second,) = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500"))).findings
    assert first.fingerprint == second.fingerprint
    assert "lh-2026-11-14.json" in second.message, "the evidence still names its report"


@POSIX
def test_runs_of_different_pages_are_judged_separately(tmp_path: Path, repo: Path) -> None:
    for name, lcp, url in [
        ("a.json", 1000, "https://example.org/"),
        ("b.json", 9000, "https://example.org/checkout?token=secret#x"),
        ("c.json", 1100, "https://example.org/"),
    ]:
        write(repo, name, lighthouse(lcp=lcp, url=url))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500")))
    (found,) = module.findings
    assert found.symbol == LCP and "on https://example.org/checkout [query " in found.message
    assert "is 9000" in found.message
    assert "secret" not in found.message and "token" not in found.message
    assert module.coverage and module.coverage.analyzed == 1


@POSIX
def test_lighthouse_reports_with_different_throttling_are_not_mixed(
    tmp_path: Path, repo: Path
) -> None:
    for name, cpu in [("a.json", 4), ("b.json", 1)]:
        body = lighthouse(lcp=3000)
        body["configSettings"]["throttling"] = {"cpuSlowdownMultiplier": cpu, "rttMs": 150}
        write(repo, name, body)
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500")))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "different environments" in module.reason


@POSIX
def test_copies_of_one_report_are_not_extra_runs(tmp_path: Path, repo: Path) -> None:
    for name in ("a.json", "b.json", "c.json"):
        write(repo, name, lighthouse(lcp=3200))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500", min_samples=3)))
    (found,) = module.findings
    assert "single sample" in found.message and found.confidence.value == "low"
    assert module.coverage and "2 identical copy(ies) of a report ignored" in (
        module.coverage.detail or ""
    )


@pytest.mark.parametrize("limit", ["9" * 400, "1" + "0" * 20])
def test_a_limit_that_would_disable_a_budget_is_refused(limit: str) -> None:
    with pytest.raises(CheckError, match="out of range"):
        check.parse_budgets([f"{LCP} <= {limit}"])


@POSIX
def test_a_number_too_large_for_a_float_is_an_unusable_measurement_not_a_crash(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "reports" / "lh.json").write_text(
        json.dumps(lighthouse()).replace("2000", "9" * 400), encoding="utf-8"
    )
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500")))
    assert module.status is ModuleStatus.INCOMPLETE and "no measurement" in (module.reason or "")


@POSIX
def test_a_benchmark_without_a_spread_is_not_reported_with_high_confidence(
    tmp_path: Path, repo: Path
) -> None:
    body = benchmark(median=0.0035, rounds=200)
    del body["benchmarks"][0]["stats"]["iqr"]
    write(repo, "bench.json", body)
    (found,) = module_of(run_key(tmp_path, repo, KEY, settings(f"{BENCH} <= 0.002"))).findings
    assert found.confidence.value == "medium"


@POSIX
def test_a_benchmark_machine_is_identified_by_its_hardware_not_its_hostname(
    tmp_path: Path, repo: Path
) -> None:
    write(repo, "a.json", benchmark(median=0.0035, node="runner-17"))
    write(repo, "b.json", benchmark(median=0.0036, node="runner-42"))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{BENCH} <= 0.002")))
    assert module.status is ModuleStatus.FINDINGS, module.reason


@POSIX
def test_a_page_without_the_metric_leaves_the_budget_not_judged(tmp_path: Path, repo: Path) -> None:
    write(repo, "home.json", lighthouse(lcp=1000, url="https://example.org/"))
    write(repo, "checkout.json", lighthouse(lcp=None, url="https://example.org/checkout"))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500")))
    assert module.status is ModuleStatus.INCOMPLETE and not module.findings
    assert module.reason is not None
    assert "no measurement on https://example.org/checkout" in module.reason


@POSIX
def test_a_missing_page_does_not_hide_a_regression_on_another(tmp_path: Path, repo: Path) -> None:
    write(repo, "home.json", lighthouse(lcp=9000, url="https://example.org/"))
    write(repo, "checkout.json", lighthouse(lcp=None, url="https://example.org/checkout"))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500")))
    assert module.status is ModuleStatus.INCOMPLETE
    (found,) = module.findings
    assert found.symbol == LCP and "9000" in found.message


@POSIX
def test_one_run_is_too_few_to_pass_a_budget(tmp_path: Path, repo: Path) -> None:
    write(repo, "lh.json", lighthouse(lcp=2000))
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500", min_samples=3)))
    assert module.status is ModuleStatus.INCOMPLETE and not module.findings
    assert module.reason is not None and "1 sample(s), at least 3 needed" in module.reason


@POSIX
def test_a_single_run_over_budget_is_reported_but_cannot_gate(tmp_path: Path, repo: Path) -> None:
    write(repo, "lh.json", lighthouse(lcp=3200))
    record = run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500", min_samples=3), mode="gate")
    module = module_of(record)
    (found,) = module.findings
    assert found.confidence == "low"
    assert module.status is ModuleStatus.INCOMPLETE
    assert record.status is RunStatus.INCOMPLETE


@POSIX
def test_enough_runs_are_judged_normally(tmp_path: Path, repo: Path) -> None:
    for name, lcp in [("a.json", 2000), ("b.json", 2100), ("c.json", 2050)]:
        body = lighthouse(lcp=lcp)
        body["fetchTime"] = name  # distinct content, same page and environment
        write(repo, name, body)
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500", min_samples=3)))
    assert module.status is ModuleStatus.PASSED and not module.findings


@POSIX
def test_benchmark_rounds_count_as_samples(tmp_path: Path, repo: Path) -> None:
    write(repo, "b.json", benchmark(median=0.001, rounds=100))
    key = "bench:tests/test_a.py::test_parse <= 0.002"
    module = module_of(run_key(tmp_path, repo, KEY, settings(key, min_samples=5)))
    assert module.status is ModuleStatus.PASSED


@POSIX
def test_pages_that_differ_only_by_query_are_judged_separately(tmp_path: Path, repo: Path) -> None:
    for number, (lcp, query) in enumerate([(1000, "fast")] * 3 + [(4000, "slow")] * 3):
        body = lighthouse(lcp=lcp, url=f"https://example.org/shop?page={query}")
        body["fetchTime"] = str(number)  # distinct runs
        write(repo, f"r{number}.json", body)
    module = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500", min_samples=3)))
    (found,) = module.findings
    assert "4000" in found.message and "on https://example.org/shop [query " in found.message
    assert "slow" not in found.message and "fast" not in found.message
    assert "page=" not in found.message


@POSIX
def test_the_query_digest_keeps_the_identity_stable_without_revealing_it(
    tmp_path: Path, repo: Path
) -> None:
    write(repo, "a.json", lighthouse(lcp=9000, url="https://example.org/shop?page=slow&t=1"))
    (first,) = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500"))).findings
    write(repo, "a.json", lighthouse(lcp=9500, url="https://example.org/shop?page=slow&t=1"))
    (again,) = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500"))).findings
    write(repo, "a.json", lighthouse(lcp=9000, url="https://example.org/shop?page=other"))
    (other,) = module_of(run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500"))).findings
    assert first.fingerprint == again.fingerprint != other.fingerprint
    assert "slow" not in first.message


@POSIX
def test_a_judged_budget_over_its_limit_fails_a_gate(tmp_path: Path, repo: Path) -> None:
    config = settings(f"{LCP} <= 2500", min_samples=1)
    write(repo, "lh.json", lighthouse(lcp=2000))
    baseline = run_key(tmp_path, repo, KEY, config, mode="gate")
    write(repo, "lh.json", lighthouse(lcp=9000))
    head = run_key(tmp_path, repo, KEY, config, mode="gate")
    (found,) = module_of(head).findings
    assert found.confidence.value != "low"
    base_sha = "b" * 40
    baseline = sealed(baseline.model_copy(update={"head_sha": base_sha}))
    head = sealed(head.model_copy(update={"base_sha": base_sha}))
    verdict = evaluate(head, manifest(KEY, config, mode="gate"), baseline=baseline)
    assert verdict.status is RunStatus.POLICY_FAILED


@POSIX
def test_confidence_follows_the_configured_minimum(tmp_path: Path, repo: Path) -> None:
    write(repo, "lh.json", lighthouse(lcp=9000))
    for minimum, expected in [(1, "medium"), (2, "low")]:
        (found,) = module_of(
            run_key(tmp_path, repo, KEY, settings(f"{LCP} <= 2500", min_samples=minimum))
        ).findings
        assert found.confidence == expected
