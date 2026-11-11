"""Stable run, module-result and finding models (spec section 3.2)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return list(Confidence).index(self)


class ModuleStatus(StrEnum):
    PASSED = "passed"
    FINDINGS = "findings"
    ERROR = "error"
    SKIPPED = "skipped"
    DISABLED = "disabled"
    NOT_APPLICABLE = "not_applicable"
    INCOMPLETE = "incomplete"
    CANCELLED = "cancelled"


class RunStatus(StrEnum):
    RUNNING = "running"
    PASSED = "passed"
    POLICY_FAILED = "policy_failed"
    INCOMPLETE = "incomplete"
    FAILED_TO_START = "failed_to_start"
    CANCELLED = "cancelled"


class VerificationStatus(StrEnum):
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    REVIEW_REQUIRED = "review_required"


class BaselineRelation(StrEnum):
    NEW = "new"
    REGRESSED = "regressed"
    EXISTING = "existing"
    RESOLVED = "resolved"
    UNCLASSIFIED = "unclassified"


class Span(_Model):
    line_start: int = Field(ge=1)
    line_end: int | None = Field(default=None, ge=1)


class RawFinding(_Model):
    """What an adapter reports, before normalization and redaction."""

    rule_id: str
    category: str
    severity: Severity
    confidence: Confidence
    path: str
    message: str
    span: Span | None = None
    symbol: str | None = None
    context: str | None = None
    evidence: str | None = None
    remediation_guidance: str | None = None
    source_diagnostic_id: str | None = None
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED


class Finding(_Model):
    finding_id: str
    fingerprint: str
    category: str
    rule_id: str
    engine: str
    engine_version: str | None
    severity: Severity
    confidence: Confidence
    path: str
    span: Span | None
    symbol: str | None
    message: str
    evidence_ref: str | None
    evidence_excerpt: str | None
    remediation_guidance: str | None
    first_seen: str
    last_seen: str
    baseline_relation: BaselineRelation = BaselineRelation.UNCLASSIFIED
    verification_status: VerificationStatus
    status: str = "open"
    provenance: tuple[dict[str, Any], ...]


class Coverage(_Model):
    analyzed: int = Field(ge=0)
    unit: str = "files"
    detail: str | None = None


class PluginProvenance(_Model):
    """Which plugin check produced a module result, and under which configuration."""

    plugin_id: str
    plugin_version: str
    package_digest: str
    check_id: str
    config_digest: str
    host_api: str


class ModuleResult(_Model):
    key: str
    status: ModuleStatus
    mode: str
    reason: str | None = None
    engine: str | None = None
    engine_version: str | None = None
    coverage: Coverage | None = None
    duration_ms: int = 0
    findings: tuple[Finding, ...] = ()
    plugin: PluginProvenance | None = None


class RunRecord(_Model):
    run_id: str
    target_id: str
    repository: str
    head_sha: str | None
    base_sha: str | None
    context: str
    profile: str
    status: RunStatus
    plan_digest: str
    manifest_digest: str
    policy_digest: str | None
    ruleset_digest: str | None
    scanner_versions: dict[str, str]
    started_at: str
    finished_at: str
    limits_used: dict[str, int]
    modules: tuple[ModuleResult, ...]
    report_digest: str

    @property
    def module_status(self) -> dict[str, str]:
        return {m.key: m.status.value for m in self.modules}

    @property
    def findings(self) -> tuple[Finding, ...]:
        return tuple(f for m in self.modules for f in m.findings)
