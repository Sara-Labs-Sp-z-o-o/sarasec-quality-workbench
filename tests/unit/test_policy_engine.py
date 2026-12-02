from __future__ import annotations

from datetime import date
from typing import Any

import pytest
from policy_support import finding, fp_of, module, plugin, record, sealed

from sarasec.baseline import LineMap
from sarasec.baseline.load import BaselineError
from sarasec.config.schema import Manifest
from sarasec.findings.models import (
    BaselineRelation,
    Confidence,
    ModuleResult,
    ModuleStatus,
    RunRecord,
    RunStatus,
    Severity,
    VerificationStatus,
)
from sarasec.policy import (
    EXIT_CANCELLED,
    EXIT_INCOMPLETE,
    EXIT_OK,
    EXIT_POLICY_BLOCKED,
    evaluate,
    exit_code,
    policy_digest,
)

TODAY = date(2026, 2, 1)
BASE = "b" * 40


def manifest(**extra: Any) -> Manifest:
    return Manifest.model_validate(
        {
            "schema_version": 1,
            "target": {"id": "t1", "repository": "o/r", "languages": ["python"]},
            **extra,
        }
    )


def waiver(**over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": "w1",
        "module": "quality.ruff",
        "fingerprint": fp_of("x"),
        "reason": "legacy module scheduled for removal",
        "approver": "wiktor",
        "created": "2026-01-10",
        "expires": "2026-03-10",
    }
    body.update(over)
    return body


def baseline_of(*findings, **kw) -> RunRecord:  # type: ignore[no-untyped-def]
    return sealed(record(module(findings=tuple(findings), **kw), head=BASE))


def head_of(*findings, **kw) -> RunRecord:  # type: ignore[no-untyped-def]
    return sealed(record(module(findings=tuple(findings), **kw), base=BASE))


def run(head: RunRecord, base: RunRecord | None = None, m: Manifest | None = None, **kw: Any):  # type: ignore[no-untyped-def]
    return evaluate(head, m or manifest(), baseline=base, today=TODAY, **kw)


def test_a_clean_gate_module_passes_without_any_baseline() -> None:
    out = run(head_of())
    assert out.status is RunStatus.PASSED and out.verdict and out.verdict.exit_code == EXIT_OK
    assert out.verdict.baseline.state == "none"


def test_gate_findings_without_a_baseline_are_incomplete_not_green() -> None:
    out = run(head_of(finding("x")))
    assert out.status is RunStatus.INCOMPLETE and out.verdict
    assert out.verdict.exit_code == EXIT_INCOMPLETE
    assert "cannot be classified" in out.verdict.incomplete[0]
    assert "no baseline was supplied" in out.verdict.incomplete[0]


def test_a_new_gate_finding_blocks() -> None:
    out = run(head_of(finding("old"), finding("fresh", line=9)), baseline_of(finding("old")))
    assert out.status is RunStatus.POLICY_FAILED and out.verdict
    assert out.verdict.exit_code == EXIT_POLICY_BLOCKED
    assert [v.finding_id for v in out.verdict.blocking] == ["F-fresh"]
    assert out.verdict.blocking[0].relation is BaselineRelation.NEW


def test_existing_debt_does_not_block_and_is_counted() -> None:
    out = run(head_of(finding("old")), baseline_of(finding("old"), finding("gone", line=2)))
    assert out.status is RunStatus.PASSED and out.verdict
    assert out.verdict.counts == {"existing": 1, "resolved": 1}
    assert [r.finding_id for r in out.verdict.baseline.resolved] == ["F-gone"]


def test_a_regression_blocks() -> None:
    base = baseline_of(finding("x", severity=Severity.LOW))
    out = run(head_of(finding("x", severity=Severity.HIGH)), base)
    assert out.status is RunStatus.POLICY_FAILED and out.verdict
    assert "regressed" in out.verdict.blocking[0].reason


def test_audit_mode_findings_never_block_or_make_the_run_incomplete() -> None:
    new = sealed(record(module(findings=(finding("x"),), mode="audit"), base=BASE))
    assert run(new, baseline_of()).status is RunStatus.PASSED
    assert run(new).status is RunStatus.PASSED


@pytest.mark.parametrize(
    ("severity", "confidence", "blocks"),
    [
        (Severity.INFO, Confidence.HIGH, False),
        (Severity.LOW, Confidence.HIGH, True),
        (Severity.HIGH, Confidence.LOW, False),
        (Severity.HIGH, Confidence.MEDIUM, True),
    ],
)
def test_default_thresholds(severity: Severity, confidence: Confidence, blocks: bool) -> None:
    head = head_of(finding("n", severity=severity, confidence=confidence))
    out = run(head, baseline_of())
    assert (out.status is RunStatus.POLICY_FAILED) is blocks


def test_a_module_threshold_overrides_the_default() -> None:
    m = manifest(
        policy={
            "thresholds": {
                "default": {"min_severity": "high"},
                "quality.ruff": {"min_severity": "info", "min_confidence": "low"},
            }
        }
    )
    weak = finding("n", severity=Severity.INFO, confidence=Confidence.LOW)
    assert run(head_of(weak), baseline_of(), m).status is RunStatus.POLICY_FAILED
    other = sealed(record(module("quality.mypy", findings=(weak,), engine="ruff"), base=BASE))
    base = sealed(record(module("quality.mypy", engine="ruff"), head=BASE))
    assert run(other, base, m).status is RunStatus.PASSED


def test_findings_below_the_threshold_do_not_make_an_unclassified_run_incomplete() -> None:
    weak = finding("n", severity=Severity.INFO)
    assert run(head_of(weak)).status is RunStatus.PASSED


def test_review_required_findings_are_listed_but_never_block() -> None:
    f = finding("n", verification=VerificationStatus.REVIEW_REQUIRED)
    out = run(head_of(f), baseline_of())
    assert out.status is RunStatus.PASSED and out.verdict
    assert [r.finding_id for r in out.verdict.review_required] == ["F-n"]


class TestCriticalLegacy:
    crit = finding("c", severity=Severity.CRITICAL)

    def test_blocks_by_default(self) -> None:
        out = run(head_of(self.crit), baseline_of(self.crit))
        assert out.status is RunStatus.POLICY_FAILED and out.verdict
        assert "existing critical" in out.verdict.blocking[0].reason

    def test_can_be_switched_off(self) -> None:
        m = manifest(policy={"critical_legacy_policy": "off"})
        assert run(head_of(self.crit), baseline_of(self.crit), m).status is RunStatus.PASSED

    def test_an_approved_waiver_records_who_accepted_it(self) -> None:
        m = manifest(waivers=[waiver(fingerprint=fp_of("c"))])
        out = run(head_of(self.crit), baseline_of(self.crit), m)
        assert out.status is RunStatus.PASSED and out.verdict
        assert (out.verdict.waived[0].waiver_id, out.verdict.waived[0].approver) == ("w1", "wiktor")


class TestWaivers:
    new = finding("n", path="src/legacy/a.py")

    def verdict(self, *waivers: dict[str, Any], today: date = TODAY) -> RunRecord:
        out = evaluate(
            head_of(self.new), manifest(waivers=list(waivers)), baseline=baseline_of(), today=today
        )
        assert out.verdict
        return out

    def by_fingerprint(self, **over: Any) -> dict[str, Any]:
        return waiver(fingerprint=fp_of("n"), **over)

    def test_a_fingerprint_waiver_accepts_exactly_that_finding(self) -> None:
        out = self.verdict(self.by_fingerprint())
        assert out.status is RunStatus.PASSED
        assert [u.state for u in out.verdict.waivers] == ["applied"]  # type: ignore[union-attr]

    def test_a_rule_and_path_waiver_accepts_matching_findings(self) -> None:
        w = waiver(rule_id="E501", path="src/legacy/**")
        w.pop("fingerprint")
        assert self.verdict(w).status is RunStatus.PASSED

    def test_a_waiver_for_another_path_rule_or_module_accepts_nothing(self) -> None:
        for over in ({"path": "src/other/**"}, {"rule_id": "F401"}, {"module": "quality.mypy"}):
            w = waiver(**{"rule_id": "E501", "path": "src/legacy/**", **over})
            w.pop("fingerprint")
            out = self.verdict(w)
            assert out.status is RunStatus.POLICY_FAILED
            assert out.verdict and out.verdict.waivers[0].state == "unused"

    def test_a_single_star_does_not_cross_directories(self) -> None:
        w = waiver(rule_id="E501", path="src/*.py")
        w.pop("fingerprint")
        assert self.verdict(w).status is RunStatus.POLICY_FAILED

    def test_an_expired_waiver_stops_accepting_and_is_reported(self) -> None:
        out = self.verdict(self.by_fingerprint(), today=date(2026, 3, 11))
        assert out.status is RunStatus.POLICY_FAILED and out.verdict
        assert out.verdict.waivers[0].state == "expired"

    def test_the_expiry_day_itself_is_still_valid(self) -> None:
        assert self.verdict(self.by_fingerprint(), today=date(2026, 3, 10)).status is (
            RunStatus.PASSED
        )

    def test_a_waiver_that_has_not_started_does_not_apply(self) -> None:
        out = self.verdict(self.by_fingerprint(), today=date(2026, 1, 9))
        assert out.status is RunStatus.POLICY_FAILED and out.verdict
        assert out.verdict.waivers[0].state == "not_yet_valid"

    def test_a_waived_finding_is_not_incomplete_without_a_baseline(self) -> None:
        out = evaluate(head_of(self.new), manifest(waivers=[self.by_fingerprint()]), today=TODAY)
        assert out.status is RunStatus.PASSED


def test_an_errored_or_incomplete_module_makes_the_run_incomplete() -> None:
    for status in (ModuleStatus.ERROR, ModuleStatus.INCOMPLETE):
        head = sealed(record(module(status=status, analyzed=0, reason="tool missing"), base=BASE))
        out = run(head, baseline_of())
        assert out.status is RunStatus.INCOMPLETE and out.verdict
        assert "tool missing" in out.verdict.incomplete[0]


@pytest.mark.parametrize("status", [ModuleStatus.ERROR, ModuleStatus.INCOMPLETE])
def test_advisory_failure_does_not_change_a_verified_check(status: ModuleStatus) -> None:
    advisory = module(
        "signals.posthog", mode="advisory", status=status, analyzed=0, reason="bad input"
    )
    head = sealed(record(module(), advisory))
    out = run(head)
    assert out.status is RunStatus.PASSED and out.verdict
    assert not out.verdict.incomplete
    assert out.modules[1] == advisory


@pytest.mark.parametrize(
    "reason", ["target checkout was modified during the run", "cannot verify read-only: I/O error"]
)
def test_checkout_integrity_failure_remains_incomplete_during_advisory(reason: str) -> None:
    advisory = module("signals.posthog", mode="advisory", status=ModuleStatus.ERROR, reason=reason)
    out = run(sealed(record(module(), advisory)))
    assert out.status is RunStatus.INCOMPLETE and out.verdict
    assert reason in out.verdict.incomplete[0]


@pytest.mark.parametrize("mode", ["advisory", "on"])
def test_optional_evidence_cannot_pass_a_pull_request_on_its_own(mode: str) -> None:
    optional = module("org.example/signals", mode=mode, status=ModuleStatus.PASSED)
    assert run(sealed(record(optional))).status is RunStatus.INCOMPLETE
    local = sealed(record(optional).model_copy(update={"context": "local"}))
    assert run(local).status is RunStatus.PASSED


def test_a_violation_wins_over_incompleteness_and_both_are_listed() -> None:
    head = sealed(
        record(
            module(findings=(finding("n"),)),
            module("quality.mypy", status=ModuleStatus.ERROR, analyzed=0, reason="boom"),
            base=BASE,
        )
    )
    out = run(head, baseline_of())
    assert out.status is RunStatus.POLICY_FAILED and out.verdict
    assert out.verdict.blocking and "boom" in out.verdict.incomplete[0]


def test_a_run_where_nothing_was_verified_is_incomplete() -> None:
    head = sealed(record(module(status=ModuleStatus.DISABLED, analyzed=0), base=BASE))
    assert run(head).status is RunStatus.INCOMPLETE


def test_cancellation_is_reported_as_cancelled() -> None:
    head = sealed(record(module(status=ModuleStatus.CANCELLED, analyzed=0), base=BASE))
    out = run(head)
    assert out.status is RunStatus.CANCELLED and out.verdict
    assert out.verdict.exit_code == EXIT_CANCELLED


def test_scanner_version_drift_is_incomplete_never_new_or_clean() -> None:
    out = run(head_of(finding("x"), version="2.0"), baseline_of(finding("x"), version="1.0"))
    assert out.status is RunStatus.INCOMPLETE and out.verdict
    assert "engine version changed" in out.verdict.incomplete[0]
    assert out.verdict.baseline.uncompared == {
        "quality.ruff": "engine version changed (1.0 -> 2.0)"
    }


@pytest.mark.parametrize(
    ("base_module", "reason"),
    [
        (module(version="1.0"), "engine version changed"),
        (module(status=ModuleStatus.INCOMPLETE, analyzed=0), "is incomplete"),
        (module("quality.mypy"), "no result for this module"),
    ],
)
@pytest.mark.parametrize("severity", [None, Severity.INFO, Severity.HIGH])
def test_completed_gate_requires_an_explicit_baseline_to_be_compatible(
    base_module: ModuleResult, reason: str, severity: Severity | None
) -> None:
    baseline = sealed(record(base_module, head=BASE, base=None))
    findings = (finding(severity=severity),) if severity is not None else ()
    head = sealed(record(module(version="2.0", findings=findings), base=BASE))
    result = run(head, baseline)
    assert result.status is RunStatus.INCOMPLETE and result.verdict
    (detail,) = result.verdict.incomplete
    assert reason in detail
    assert result.modules == head.modules


def test_plugin_package_drift_is_incomplete() -> None:
    base = baseline_of(finding("x"), provenance=plugin())
    head = head_of(finding("x"), provenance=plugin(package_digest="sha256:" + "2" * 64))
    assert run(head, base).status is RunStatus.INCOMPLETE


def test_a_baseline_for_another_revision_is_unusable_and_classifies_nothing() -> None:
    other = sealed(record(module(findings=(finding("x"),)), head="c" * 40))
    out = run(head_of(finding("x")), other)
    assert out.status is RunStatus.INCOMPLETE and out.verdict
    assert out.verdict.baseline.state == "unusable"
    assert "not the base revision" in (out.verdict.baseline.reason or "")


def test_a_baseline_for_another_target_is_an_error() -> None:
    other = sealed(record(module(), head=BASE, target="t2"))
    with pytest.raises(BaselineError):
        run(head_of(), other)


def test_a_rename_map_carries_debt_across_a_moved_file() -> None:
    old = finding("old", path="src/old.py")
    moved = finding("new", path="src/new.py")
    out = run(head_of(moved), baseline_of(old), renames={"src/new.py": "src/old.py"})
    assert out.status is RunStatus.PASSED


def test_evaluation_keeps_scan_evidence_and_is_reproducible() -> None:
    head, base = head_of(finding("old")), baseline_of(finding("old"))
    first, second = run(head, base), run(head, base)
    assert first.report_digest == head.report_digest
    assert first.verdict and second.verdict
    assert first.verdict.verdict_digest == second.verdict.verdict_digest
    assert first.policy_digest == policy_digest(manifest())


def test_the_verdict_depends_on_the_evaluation_date() -> None:
    m = manifest(waivers=[waiver(fingerprint=fp_of("n"))])
    head, base = head_of(finding("n")), baseline_of()
    early = evaluate(head, m, baseline=base, today=date(2026, 3, 10))
    late = evaluate(head, m, baseline=base, today=date(2026, 3, 11))
    assert (early.status, late.status) == (RunStatus.PASSED, RunStatus.POLICY_FAILED)
    assert early.verdict and late.verdict
    assert early.verdict.verdict_digest != late.verdict.verdict_digest


def test_policy_digest_covers_waivers_and_thresholds() -> None:
    plain = policy_digest(manifest())
    assert plain != policy_digest(manifest(waivers=[waiver()]))
    assert plain != policy_digest(manifest(policy={"thresholds": {"default": {}}}))


def test_exit_codes_follow_the_spec() -> None:
    assert [
        exit_code(s) for s in (RunStatus.PASSED, RunStatus.POLICY_FAILED, RunStatus.INCOMPLETE)
    ] == [0, 1, 2]
    assert exit_code(RunStatus.FAILED_TO_START) == 3
    assert exit_code(RunStatus.CANCELLED) == 130
    assert exit_code(RunStatus.RUNNING) != 0


def test_an_added_occurrence_blocks_and_the_verdict_says_why() -> None:
    out = run(
        head_of(finding("x", occurrences=2)),
        baseline_of(finding("x", occurrences=1)),
    )
    assert out.status is RunStatus.POLICY_FAILED and out.verdict
    assert "occurrences rose from 1 to 2" in out.verdict.blocking[0].reason


def test_a_severity_regression_names_the_severities() -> None:
    out = run(
        head_of(finding("x", severity=Severity.HIGH)),
        baseline_of(finding("x", severity=Severity.LOW)),
    )
    assert out.verdict and "severity rose from low to high" in out.verdict.blocking[0].reason


class TestWaiversAndOccurrences:
    """A waiver approves what was reviewed: more occurrences need a new approval."""

    def waived_manifest(self, **over: Any) -> Manifest:
        return manifest(waivers=[waiver(fingerprint=fp_of("x"), **over)])

    def test_a_second_occurrence_of_a_waived_finding_blocks(self) -> None:
        m = self.waived_manifest()
        base = baseline_of(finding("x", occurrences=1))
        assert run(head_of(finding("x", occurrences=1)), base, m).status is RunStatus.PASSED
        out = run(head_of(finding("x", occurrences=2)), base, m)
        assert out.status is RunStatus.POLICY_FAILED and out.verdict
        assert "occurrences rose from 1 to 2" in out.verdict.blocking[0].reason
        assert [w.state for w in out.verdict.waivers] == ["exceeded"]
        assert out.verdict.waived == ()

    def test_raising_the_approved_count_approves_them(self) -> None:
        m = self.waived_manifest(occurrences=2)
        out = run(head_of(finding("x", occurrences=2)), baseline_of(finding("x")), m)
        assert out.status is RunStatus.PASSED and out.verdict
        assert [w.state for w in out.verdict.waivers] == ["applied"]

    def test_a_waived_finding_that_grew_past_the_bound_is_incomplete_without_a_baseline(
        self,
    ) -> None:
        out = evaluate(head_of(finding("x", occurrences=2)), self.waived_manifest(), today=TODAY)
        assert out.status is RunStatus.INCOMPLETE

    def test_a_replaced_occurrence_with_the_same_count_needs_a_new_approval(self) -> None:
        m = self.waived_manifest()
        base = baseline_of(finding("x", line=10))
        head = head_of(finding("x", line=30))
        replaced = LineMap(files={"src/a.py": ((10, 1, 10, 1),)})
        assert run(head, base, m).status is RunStatus.PASSED  # a move, without a diff
        out = run(head, base, m, lines=replaced)
        assert out.status is RunStatus.POLICY_FAILED and out.verdict
        assert "not on an unchanged baseline line" in out.verdict.blocking[0].reason
        assert [w.state for w in out.verdict.waivers] == ["exceeded"]
        assert out.verdict.waived == ()

    def test_an_unmoved_waived_occurrence_stays_covered_with_a_diff(self) -> None:
        out = run(
            head_of(finding("x", line=13)),
            baseline_of(finding("x", line=10)),
            self.waived_manifest(),
            lines=LineMap(files={"src/a.py": ((1, 0, 1, 3),)}),
        )
        assert out.status is RunStatus.PASSED

    def test_an_unreadable_diff_does_not_leave_a_waiver_covering_a_replacement(self) -> None:
        out = run(
            head_of(finding("x", line=30)),
            baseline_of(finding("x", line=10)),
            self.waived_manifest(),
            lines=LineMap(reliable=False),
        )
        assert out.status is RunStatus.POLICY_FAILED

    def test_a_rule_and_path_waiver_still_covers_the_whole_class(self) -> None:
        w = waiver(rule_id="E501", path="src/**")
        w.pop("fingerprint")
        out = run(
            head_of(finding("x", occurrences=3)),
            baseline_of(finding("x", occurrences=1)),
            manifest(waivers=[w]),
        )
        assert out.status is RunStatus.PASSED
