"""Deterministic verdict: classified findings + manifest policy -> run status and exit code.

Rules, in order of precedence:

* a cancelled module cancels the run
* a gate-mode finding that is new or regressed, at or above the module's severity and
  confidence thresholds, blocks, unless an active waiver covers it
* a pre-existing critical gate finding blocks while ``critical_legacy_policy`` is
  ``explicit_approval_required``, unless an active waiver records its approval
* a gate-mode finding that could not be compared with a baseline makes the run incomplete
* a check that errored, was incomplete or was not configured makes the run incomplete
* advisory modules affect completeness only in standalone advisory runs outside pull requests
* audit-mode findings and findings that need review are reported and never block
* a run in which nothing was verified is incomplete

A proven violation wins over incompleteness: the verdict is ``policy_failed`` and still lists
what was incomplete. Only model-independent inputs are read, so the same report, manifest,
baseline and evaluation date always give the same verdict.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from datetime import UTC, date, datetime

from sarasec.baseline import LineMap, classify
from sarasec.baseline.load import unusable_reason
from sarasec.config.loader import canonical_json, sha256_hex
from sarasec.config.schema import Manifest, Waiver
from sarasec.core.modules import Mode
from sarasec.core.planner import Context
from sarasec.core.runner import CHECKOUT_CHANGED, CHECKOUT_VERIFICATION_FAILED
from sarasec.findings.models import (
    BaselineRelation,
    BaselineSummary,
    Finding,
    FindingRef,
    ModuleResult,
    ModuleStatus,
    RunRecord,
    RunStatus,
    Severity,
    Verdict,
    VerificationStatus,
    Violation,
    WaivedFinding,
    WaiverUse,
)
from sarasec.policy import waivers as waiver_rules

EXIT_OK = 0
EXIT_POLICY_BLOCKED = 1
EXIT_INCOMPLETE = 2
EXIT_INVALID_CONFIG = 3
EXIT_CANCELLED = 130

_EXIT_CODES = {
    RunStatus.PASSED: EXIT_OK,
    RunStatus.POLICY_FAILED: EXIT_POLICY_BLOCKED,
    RunStatus.INCOMPLETE: EXIT_INCOMPLETE,
    RunStatus.RUNNING: EXIT_INCOMPLETE,  # never a success
    RunStatus.FAILED_TO_START: EXIT_INVALID_CONFIG,
    RunStatus.CANCELLED: EXIT_CANCELLED,
}
_INCOMPLETE = frozenset({ModuleStatus.ERROR, ModuleStatus.INCOMPLETE})


def exit_code(status: RunStatus) -> int:
    return _EXIT_CODES[status]


def policy_digest(manifest: Manifest) -> str:
    """Digest of everything that decides a verdict besides the findings themselves."""
    body = {
        "policy": manifest.policy.model_dump(mode="json"),
        "waivers": [w.model_dump(mode="json") for w in manifest.waivers],
    }
    return sha256_hex(canonical_json(body))


def _ref(module: str, f: Finding) -> FindingRef:
    return FindingRef(
        module=module,
        finding_id=f.finding_id,
        fingerprint=f.fingerprint,
        rule_id=f.rule_id,
        path=f.path,
        severity=f.severity,
        relation=f.baseline_relation,
    )


def _block_reason(
    f: Finding, legacy_needs_approval: bool, below_threshold: bool, regression: str | None
) -> str | None:
    if below_threshold:
        return None
    if f.baseline_relation is BaselineRelation.NEW:
        return "new finding at or above the gate threshold"
    if f.baseline_relation is BaselineRelation.REGRESSED:
        return f"finding regressed against the baseline ({regression or 'worse than before'})"
    if (
        f.baseline_relation is BaselineRelation.EXISTING
        and f.severity is Severity.CRITICAL
        and legacy_needs_approval
    ):
        return "existing critical finding without an approved waiver"
    return None


def _evaluate_gate(
    module: ModuleResult,
    manifest: Manifest,
    active: tuple[Waiver, ...],
    uses: Counter[str],
    exceeded: Counter[str],
    uncompared: Mapping[str, str],
    regressions: Mapping[tuple[str, str], str],
    replaced: frozenset[tuple[str, str]],
) -> tuple[list[Violation], list[WaivedFinding], list[FindingRef], list[str]]:
    threshold = manifest.policy.threshold_for(module.key)
    legacy = manifest.policy.critical_legacy_policy == "explicit_approval_required"
    blocking: list[Violation] = []
    waived: list[WaivedFinding] = []
    review: list[FindingRef] = []
    unclassified = 0
    for f in module.findings:
        swapped = (module.key, f.fingerprint) in replaced
        for w in active:
            if waiver_rules.exceeds(w, module.key, f, swapped):
                exceeded[w.id] += 1
        cover = next((w for w in active if waiver_rules.matches(w, module.key, f, swapped)), None)
        if cover is not None:
            uses[cover.id] += 1
            waived.append(
                WaivedFinding(
                    **_ref(module.key, f).model_dump(),
                    waiver_id=cover.id,
                    approver=cover.approver,
                    expires=cover.expires.isoformat(),
                )
            )
            continue
        if f.verification_status is VerificationStatus.REVIEW_REQUIRED:
            review.append(_ref(module.key, f))
            continue
        below = (
            f.severity.rank < threshold.min_severity.rank
            or f.confidence.rank < threshold.min_confidence.rank
        )
        if f.baseline_relation is BaselineRelation.UNCLASSIFIED:
            if not below:
                unclassified += 1
            continue
        why = _block_reason(f, legacy, below, regressions.get((module.key, f.fingerprint)))
        if why is not None:
            blocking.append(
                Violation(
                    **_ref(module.key, f).model_dump(),
                    reason=why,
                    occurrences_replaced=swapped,
                )
            )
    reasons: list[str] = []
    if unclassified:
        cause = uncompared.get(module.key, "no baseline relation")
        reasons.append(
            f"{module.key}: {unclassified} gate finding(s) cannot be classified ({cause})"
        )
    return blocking, waived, review, reasons


def _waiver_state(window: str, used: int, exceeded: int) -> str:
    if window != "applied" or used:
        return window
    return "exceeded" if exceeded else "unused"


def evaluate(
    record: RunRecord,
    manifest: Manifest,
    *,
    baseline: RunRecord | None = None,
    baseline_source: str | None = None,
    renames: Mapping[str, str] | None = None,
    lines: LineMap | None = None,
    today: date | None = None,
) -> RunRecord:
    """Classify against the baseline, apply policy and return the record with its verdict.

    Raises ``BaselineError`` when the baseline belongs to another target.
    """
    today = today or datetime.now(UTC).date()
    unusable = unusable_reason(baseline, record) if baseline is not None else None
    comparison = classify(record, baseline, renames=renames, lines=lines, unusable_reason=unusable)
    classified = comparison.record
    uncompared = {m.key: m.reason or "not compared" for m in comparison.incompatible()}

    states = {w.id: waiver_rules.state(w, today) for w in manifest.waivers}
    active = tuple(w for w in manifest.waivers if states[w.id] == "applied")
    uses: Counter[str] = Counter()
    exceeded: Counter[str] = Counter()
    blocking: list[Violation] = []
    waived: list[WaivedFinding] = []
    review: list[FindingRef] = []
    incomplete: list[str] = []
    if record.only is not None:
        incomplete.append(f"diagnostic scope: only {record.only}; full profile verification needed")

    checks = tuple(m for m in classified.modules if m.mode != Mode.ADVISORY.value)
    check_modes = {Mode.AUDIT.value, Mode.GATE.value}
    omitted = {ModuleStatus.DISABLED, ModuleStatus.NOT_APPLICABLE, ModuleStatus.SKIPPED}
    pull_request = record.context == Context.PULL_REQUEST.value
    use_checks = pull_request or any(
        m.mode in check_modes and m.status not in omitted for m in checks
    )
    required_results = checks if use_checks else classified.modules
    for module in classified.modules:
        reason = module.reason or "no reason"
        checkout_failure = module.status is ModuleStatus.ERROR and reason.startswith(
            (CHECKOUT_CHANGED, CHECKOUT_VERIFICATION_FAILED)
        )
        included = not use_checks or module.mode != Mode.ADVISORY.value
        if module.status in _INCOMPLETE and (included or checkout_failure):
            incomplete.append(f"{module.key}: {module.status.value} ({reason})")
        if module.mode != Mode.GATE.value or module.status not in {
            ModuleStatus.PASSED,
            ModuleStatus.FINDINGS,
        }:
            continue
        gate_incomplete: list[str] = []
        if module.status is ModuleStatus.FINDINGS:
            b, w, r, gate_incomplete = _evaluate_gate(
                module,
                manifest,
                active,
                uses,
                exceeded,
                uncompared,
                comparison.regressions,
                comparison.replaced,
            )
            blocking += b
            waived += w
            review += r
        if not gate_incomplete and baseline is not None and module.key in uncompared:
            gate_incomplete.append(
                f"{module.key}: cannot compare with baseline ({uncompared[module.key]})"
            )
        incomplete += gate_incomplete

    evidence = (m for m in required_results if not pull_request or m.mode in check_modes)
    if not any(m.status in {ModuleStatus.PASSED, ModuleStatus.FINDINGS} for m in evidence):
        incomplete.append(
            "no audit or gate check produced a verified result"
            if pull_request
            else "no module produced a verified result"
        )

    if record.status is RunStatus.CANCELLED or any(
        m.status is ModuleStatus.CANCELLED for m in classified.modules
    ):
        status = RunStatus.CANCELLED
    elif blocking:
        status = RunStatus.POLICY_FAILED
    elif incomplete:
        status = RunStatus.INCOMPLETE
    else:
        status = RunStatus.PASSED

    waiver_uses = tuple(
        WaiverUse(
            id=w.id,
            module=w.module,
            state=_waiver_state(states[w.id], uses[w.id], exceeded[w.id]),
            matched=uses[w.id],
            approver=w.approver,
            expires=w.expires.isoformat(),
        )
        for w in manifest.waivers
    )
    counts = Counter(f.baseline_relation.value for f in classified.findings)
    counts["resolved"] = len(comparison.resolved)
    summary = BaselineSummary(
        state="none" if baseline is None else ("unusable" if unusable else "used"),
        source=baseline_source,
        reason=unusable,
        base_sha=record.base_sha,
        resolved=tuple(_ref(r.module, r.finding) for r in comparison.resolved),
        uncompared=dict(sorted(uncompared.items())),
    )
    body = Verdict(
        status=status,
        exit_code=exit_code(status),
        policy_digest=policy_digest(manifest),
        evaluated_on=today.isoformat(),
        blocking=tuple(blocking),
        incomplete=tuple(incomplete),
        waived=tuple(waived),
        waivers=waiver_uses,
        review_required=tuple(review),
        baseline=summary,
        counts=dict(sorted(counts.items())),
        verdict_digest="",
    )
    digest = sha256_hex(canonical_json(body.model_dump(mode="json", exclude={"verdict_digest"})))
    verdict = body.model_copy(update={"verdict_digest": digest})
    return classified.model_copy(
        update={"status": status, "policy_digest": verdict.policy_digest, "verdict": verdict}
    )
