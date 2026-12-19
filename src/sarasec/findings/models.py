"""Stable run, module-result and finding models (spec section 3.2)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SerializerFunctionWrapHandler, model_serializer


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

    @property
    def occurrence_count(self) -> int:
        """How many places the tool reported this finding. Normalization merges findings with
        the same engine, rule, path and message into one fingerprint and keeps each place as a
        provenance entry."""
        return max(1, len(self.provenance))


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


class SandboxProvenance(_Model):
    """The host execution boundary recorded for an accepted check result."""

    backend: Literal["appcontainer", "bubblewrap", "sandbox-exec"]
    network: Literal["denied", "brokered"]

    @property
    def label(self) -> str:
        network = "no network" if self.network == "denied" else "brokered network"
        capabilities = "registryRead, " if self.backend == "appcontainer" else ""
        return f"{self.backend} ({capabilities}{network})"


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
    sandbox: SandboxProvenance | None = None

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        body: dict[str, Any] = handler(self)
        if self.sandbox is None:
            body.pop("sandbox", None)
        return body

    @property
    def note(self) -> str | None:
        """What a human reading the result should be told: the reason when there is one, else
        the coverage detail, which is where a passing check says what its pass did not include."""
        if self.reason:
            return self.reason
        return self.coverage.detail if self.coverage and self.coverage.detail else None


class FindingRef(_Model):
    """A finding named in a verdict, without repeating its evidence."""

    module: str
    finding_id: str
    fingerprint: str
    rule_id: str
    path: str
    severity: Severity
    relation: BaselineRelation


class Violation(FindingRef):
    reason: str
    occurrences_replaced: bool | None = None  # unknown in reports saved before this field

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        body: dict[str, Any] = handler(self)
        if self.occurrences_replaced is None:
            body.pop("occurrences_replaced", None)
        return body


class WaivedFinding(FindingRef):
    waiver_id: str
    approver: str
    expires: str


class WaiverUse(_Model):
    """What happened to one configured waiver in this evaluation."""

    id: str
    module: str
    state: str  # applied | unused | expired | not_yet_valid
    matched: int
    approver: str
    expires: str


class BaselineSummary(_Model):
    state: str  # none | used | unusable
    source: str | None = None
    reason: str | None = None
    base_sha: str | None = None
    resolved: tuple[FindingRef, ...] = ()
    uncompared: dict[str, str] = Field(default_factory=dict)


class Verdict(_Model):
    status: RunStatus
    exit_code: int
    policy_digest: str
    evaluated_on: str
    blocking: tuple[Violation, ...] = ()
    incomplete: tuple[str, ...] = ()
    waived: tuple[WaivedFinding, ...] = ()
    waivers: tuple[WaiverUse, ...] = ()
    review_required: tuple[FindingRef, ...] = ()
    baseline: BaselineSummary
    counts: dict[str, int] = Field(default_factory=dict)
    verdict_digest: str


class CheckoutProvenance(_Model):
    """Observations, not proof that the checkout stayed unchanged during the scan."""

    observed_head: str | None
    state_before: Literal["clean", "dirty", "unknown"]
    state_after: Literal["clean", "dirty", "unknown"]
    head_after: str | None
    revision_matches: bool | None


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
    integrity: str | None = None
    verdict: Verdict | None = None
    checkout: CheckoutProvenance | None = None
    only: str | None = None

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        body: dict[str, Any] = handler(self)
        if self.only is None:
            body.pop("only", None)
        return body

    @property
    def module_status(self) -> dict[str, str]:
        return {m.key: m.status.value for m in self.modules}

    @property
    def findings(self) -> tuple[Finding, ...]:
        return tuple(f for m in self.modules for f in m.findings)
