"""Builders for run records used by the baseline, policy and export tests."""

from __future__ import annotations

import hashlib

from sarasec.findings.models import (
    BaselineRelation,
    Confidence,
    Coverage,
    Finding,
    ModuleResult,
    ModuleStatus,
    PluginProvenance,
    RunRecord,
    RunStatus,
    Severity,
    Span,
    VerificationStatus,
)

STAMP = "2026-01-01T00:00:00+00:00"


def fp_of(name: str) -> str:
    """A valid 64-hex fingerprint for a short test name."""
    return hashlib.sha256(name.encode()).hexdigest()


def finding(
    fp: str = "f1",
    *,
    rule: str = "E501",
    path: str = "src/a.py",
    severity: Severity = Severity.MEDIUM,
    confidence: Confidence = Confidence.HIGH,
    line: int = 3,
    message: str = "line too long",
    symbol: str | None = None,
    verification: VerificationStatus = VerificationStatus.VERIFIED,
    engine: str = "ruff",
    relation: BaselineRelation = BaselineRelation.UNCLASSIFIED,
    occurrences: int = 1,
) -> Finding:
    return Finding(
        finding_id=f"F-{fp}",
        fingerprint=fp_of(fp),
        category="lint",
        rule_id=rule,
        engine=engine,
        engine_version="1.0",
        severity=severity,
        confidence=confidence,
        path=path,
        span=Span(line_start=line),
        symbol=symbol,
        message=message,
        evidence_ref=None,
        evidence_excerpt=None,
        remediation_guidance=None,
        first_seen=STAMP,
        last_seen=STAMP,
        baseline_relation=relation,
        verification_status=verification,
        provenance=tuple(
            {"engine": engine, "source_diagnostic_id": None, "line": line + i}
            for i in range(occurrences)
        ),
    )


def plugin(**over: str) -> PluginProvenance:
    body = {
        "plugin_id": "org.sarasec.quality",
        "plugin_version": "0.1.0",
        "package_digest": "sha256:" + "1" * 64,
        "check_id": "org.sarasec.quality/ruff",
        "config_digest": "c" * 64,
        "host_api": "1.1",
    }
    body.update(over)
    return PluginProvenance(**body)


def module(
    key: str = "quality.ruff",
    findings: tuple[Finding, ...] = (),
    *,
    status: ModuleStatus | None = None,
    mode: str = "gate",
    engine: str | None = "ruff",
    version: str | None = "1.0",
    analyzed: int = 5,
    unit: str = "files",
    reason: str | None = None,
    provenance: PluginProvenance | None = None,
) -> ModuleResult:
    chosen = status or (ModuleStatus.FINDINGS if findings else ModuleStatus.PASSED)
    return ModuleResult(
        key=key,
        status=chosen,
        mode=mode,
        reason=reason,
        engine=engine,
        engine_version=version,
        coverage=Coverage(analyzed=analyzed, unit=unit) if analyzed else None,
        findings=findings,
        plugin=provenance,
    )


def record(
    *modules: ModuleResult,
    status: RunStatus = RunStatus.PASSED,
    head: str | None = "h" * 40,
    base: str | None = "b" * 40,
    target: str = "t1",
    repository: str = "o/r",
) -> RunRecord:
    return RunRecord(
        run_id="r1",
        target_id=target,
        repository=repository,
        head_sha=head,
        base_sha=base,
        context="pull_request",
        profile="standard",
        status=status,
        plan_digest="p" * 64,
        manifest_digest="m" * 64,
        policy_digest=None,
        ruleset_digest=None,
        scanner_versions={},
        started_at=STAMP,
        finished_at=STAMP,
        limits_used={},
        modules=modules,
        report_digest="d" * 64,
    )


def sealed(run: RunRecord) -> RunRecord:
    """The record with a report digest that matches its content, as a real run carries."""
    from sarasec.core.runner import compute_seal, recompute_report_digest

    digested = run.model_copy(update={"report_digest": recompute_report_digest(run)})
    return digested.model_copy(update={"integrity": compute_seal(digested)})
