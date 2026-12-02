"""Run orchestration: plan -> module results -> run record.

Truthfulness rules enforced here:
* an enabled module without an adapter is ``incomplete``, never ``passed``
* zero findings with zero coverage is ``incomplete``, never ``passed``
* adapter crashes and target modification are ``error``, never ``passed``
* adapter output is normalized and redacted before it is kept
"""

from __future__ import annotations

import hashlib
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path

from sarasec.config.loader import canonical_json
from sarasec.config.schema import Manifest
from sarasec.core.adapter import Adapter, AdapterContext
from sarasec.core.executor import CommandPolicy, ExecError
from sarasec.core.modules import Mode
from sarasec.core.planner import Plan, PlanEntry, PlanStatus
from sarasec.core.snapshot import SnapshotError, snapshot_tree
from sarasec.findings.models import (
    BaselineRelation,
    Coverage,
    ModuleResult,
    ModuleStatus,
    RunRecord,
    RunStatus,
)
from sarasec.findings.normalizer import normalize_findings
from sarasec.findings.redaction import redact

Clock = Callable[[], str]
ModuleProgress = Callable[[str, ModuleResult | None], None]


def utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def new_run_id() -> str:
    return uuid.uuid4().hex


def compute_report_digest(record_body: dict[str, object]) -> str:
    """Digest of reproducible content only: no run id and no timestamps."""
    return hashlib.sha256(canonical_json(record_body).encode("utf-8")).hexdigest()


def _stable_body(
    plan_digest: str,
    manifest_digest: str,
    modules: tuple[ModuleResult, ...],
    versions: dict[str, str],
) -> dict[str, object]:
    stable_modules = []
    for m in modules:
        d = m.model_dump(mode="json", exclude={"duration_ms"})
        if d.get("plugin") is None:
            d.pop("plugin", None)  # built-in report digests stay what they were
        for f in d["findings"]:
            f.pop("first_seen"), f.pop("last_seen")
            f["baseline_relation"] = BaselineRelation.UNCLASSIFIED.value  # scan evidence only
        stable_modules.append(d)
    return {
        "plan_digest": plan_digest,
        "manifest_digest": manifest_digest,
        "scanner_versions": dict(sorted(versions.items())),
        "modules": stable_modules,
    }


def recompute_report_digest(record: RunRecord) -> str:
    """The report digest a record's content should carry. Baseline classification and the
    verdict are not part of it, so a classified record still verifies against its scan digest."""
    body = _stable_body(
        record.plan_digest, record.manifest_digest, record.modules, record.scanner_versions
    )
    return compute_report_digest(body)


SEAL_VERSION = 1


def compute_seal(record: RunRecord) -> str:
    """Versioned integrity seal over the scan evidence and the identity the report claims.

    It covers the report digest together with target, repository, revisions, context, profile
    and plan and manifest digests, so editing any of them, for example to pass a report off as
    the scan of another revision, no longer verifies. Status, verdict and baseline
    classification are outside it: policy sets those after the scan. The seal detects edits; it
    does not authenticate who produced the report.
    """
    body: dict[str, object] = {
        "report_digest": record.report_digest,
        "target_id": record.target_id,
        "repository": record.repository,
        "head_sha": record.head_sha,
        "base_sha": record.base_sha,
        "context": record.context,
        "profile": record.profile,
        "plan_digest": record.plan_digest,
        "manifest_digest": record.manifest_digest,
    }
    if record.checkout is not None:
        body["checkout"] = record.checkout.model_dump(mode="json")
    return f"v{SEAL_VERSION}:" + hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def _static_result(entry: PlanEntry, status: ModuleStatus, reason: str) -> ModuleResult:
    return ModuleResult(
        key=entry.key,
        status=status,
        mode=entry.mode,
        reason=reason,
        engine=entry.engine,
        plugin=entry.plugin,
    )


def aggregate_status(modules: tuple[ModuleResult, ...]) -> RunStatus:
    """The status of a scan before policy is applied (see ``sarasec.policy.evaluate``).

    A gate-mode module with findings yields ``incomplete`` here: its gate has not been
    evaluated yet, so a scan result on its own can never be reported as passed.
    """
    statuses = {m.status for m in modules}
    if ModuleStatus.CANCELLED in statuses:
        return RunStatus.CANCELLED
    if statuses & {ModuleStatus.ERROR, ModuleStatus.INCOMPLETE}:
        return RunStatus.INCOMPLETE
    if any(m.status is ModuleStatus.FINDINGS and m.mode == Mode.GATE.value for m in modules):
        return RunStatus.INCOMPLETE  # an unevaluated gate must never read as passed
    if not statuses & {ModuleStatus.PASSED, ModuleStatus.FINDINGS}:
        return RunStatus.INCOMPLETE  # every module disabled or skipped: nothing was verified
    return RunStatus.PASSED


CHECKOUT_VERIFICATION_FAILED = "cannot verify read-only: "
CHECKOUT_CHANGED = "target checkout was modified during the run"


def _run_module(
    entry: PlanEntry,
    adapter: Adapter,
    manifest: Manifest,
    repo_path: Path,
    cancel: threading.Event,
    policy: CommandPolicy,
    clock: Clock,
    versions: dict[str, str],
    before: str | None = None,
    *,
    head_sha: str | None = None,
) -> tuple[ModuleResult, str | None]:
    """Run one module. Also returns the post-run tree digest (None when it is unknown), which
    the next module reuses as its pre-run digest since nothing runs in between."""
    started = time.monotonic()
    if before is None:
        try:
            before = snapshot_tree(repo_path)
        except SnapshotError as exc:
            why = CHECKOUT_VERIFICATION_FAILED + redact(str(exc))
            return _static_result(entry, ModuleStatus.ERROR, why), None
    ctx = AdapterContext(manifest, repo_path, entry, cancel, policy, head_sha=head_sha)
    failure = None
    try:
        result = adapter.run(ctx)
    except ExecError as exc:
        failure = f"command refused: {redact(str(exc))}"
        result = None
    except Exception as exc:  # adapter crash must not look like a clean scan
        failure = f"adapter crashed: {type(exc).__name__}: {redact(str(exc))}"
        result = None
    duration_ms = int((time.monotonic() - started) * 1000)

    try:
        after = snapshot_tree(repo_path)
    except SnapshotError as exc:
        why = CHECKOUT_VERIFICATION_FAILED + redact(str(exc))
        return _static_result(entry, ModuleStatus.ERROR, why), None
    if before != after:
        return _static_result(entry, ModuleStatus.ERROR, CHECKOUT_CHANGED), after
    if result is None:
        return _static_result(
            entry, ModuleStatus.ERROR, failure or "adapter returned no result"
        ), after

    tool_version = redact(result.tool_version, 64) if result.tool_version else None
    coverage = (
        Coverage(
            analyzed=result.coverage.analyzed,
            unit=redact(result.coverage.unit, 32),
            detail=redact(result.coverage.detail, 200) if result.coverage.detail else None,
        )
        if result.coverage
        else None
    )
    versions.update({redact(k, 64): redact(v, 64) for k, v in result.scanner_versions.items()})
    if tool_version and entry.engine:
        versions[entry.engine] = tool_version
    findings = tuple(
        normalize_findings(
            result.findings,
            engine=entry.engine or entry.key,
            engine_version=tool_version,
            seen_at=clock(),
            advisory=adapter.advisory,
        )
    )
    reason: str | None = None
    if cancel.is_set():
        status = ModuleStatus.CANCELLED
        reason = "cancelled"
    elif result.errors:
        status = ModuleStatus.ERROR
        reason = "; ".join(redact(e, 200) for e in result.errors[:5])
    elif result.incomplete_reason:
        status = ModuleStatus.INCOMPLETE
        reason = redact(result.incomplete_reason, 200)
    elif coverage is None or coverage.analyzed == 0:
        status = ModuleStatus.INCOMPLETE
        reason = "nothing was analyzed; zero findings with zero coverage is not a pass"
        if coverage is not None and coverage.detail:
            reason = f"{reason} ({coverage.detail})"
    elif findings:
        status = ModuleStatus.FINDINGS
    else:
        status = ModuleStatus.PASSED
    module = ModuleResult(
        key=entry.key,
        status=status,
        mode=entry.mode,
        reason=reason,
        engine=entry.engine,
        engine_version=tool_version,
        coverage=coverage,
        duration_ms=duration_ms,
        findings=findings,
        plugin=entry.plugin,
    )
    return module, after


def execute_plan(
    plan: Plan,
    manifest: Manifest,
    repo_path: Path,
    adapters: Mapping[str, Adapter],
    *,
    policy: CommandPolicy,
    cancel: threading.Event | None = None,
    head_sha: str | None = None,
    base_sha: str | None = None,
    clock: Clock = utc_now,
    run_id: str | None = None,
    on_start: Callable[[str, str], None] | None = None,
    on_module: ModuleProgress | None = None,
) -> RunRecord:
    """Run a plan. Report adapter starts with None and handled entries with their result."""
    cancel = cancel or threading.Event()
    run_id = run_id or new_run_id()
    started_at = clock()
    if on_start:
        on_start(run_id, started_at)
    repo_path = repo_path.resolve()
    modules: list[ModuleResult] = []
    versions: dict[str, str] = {}
    modules_run = 0
    tree_digest: str | None = None

    try:
        for entry in plan.entries:
            if entry.status is PlanStatus.DISABLED:
                modules.append(
                    _static_result(entry, ModuleStatus.DISABLED, entry.reason or "disabled")
                )
            elif entry.status is PlanStatus.BLOCKED_NETWORK:
                modules.append(
                    _static_result(entry, ModuleStatus.SKIPPED, entry.reason or "blocked")
                )
            elif entry.status is PlanStatus.UNAVAILABLE:
                # A required check that cannot run is incomplete, never a pass.
                modules.append(
                    _static_result(entry, ModuleStatus.INCOMPLETE, entry.reason or "unavailable")
                )
            elif entry.status is PlanStatus.NOT_APPLICABLE:
                modules.append(
                    _static_result(
                        entry, ModuleStatus.NOT_APPLICABLE, entry.reason or "not applicable"
                    )
                )
            elif entry.status is PlanStatus.NOT_CONFIGURED:
                modules.append(
                    _static_result(entry, ModuleStatus.INCOMPLETE, entry.reason or "not configured")
                )
            elif cancel.is_set():
                modules.append(
                    _static_result(entry, ModuleStatus.CANCELLED, "cancelled before start")
                )
            elif (adapter := adapters.get(entry.key)) is None:
                modules.append(
                    _static_result(
                        entry, ModuleStatus.INCOMPLETE, "no adapter installed for this module"
                    )
                )
            else:
                if on_module is not None:
                    on_module(entry.key, None)
                modules_run += 1
                module, tree_digest = _run_module(
                    entry,
                    adapter,
                    manifest,
                    repo_path,
                    cancel,
                    policy,
                    clock,
                    versions,
                    before=tree_digest,
                    head_sha=head_sha,
                )
                modules.append(module)
            if on_module is not None:
                on_module(entry.key, modules[-1])
    except KeyboardInterrupt:
        cancel.set()
        done = {m.key for m in modules}
        for entry in plan.entries:
            if entry.key not in done:
                module = _static_result(entry, ModuleStatus.CANCELLED, "interrupted")
                modules.append(module)
                if on_module is not None:
                    on_module(entry.key, module)

    final = tuple(modules)
    unsealed = RunRecord(
        run_id=run_id,
        target_id=plan.target_id,
        repository=manifest.target.repository,
        head_sha=head_sha,
        base_sha=base_sha,
        context=plan.context.value,
        profile=plan.profile,
        status=aggregate_status(final),
        plan_digest=plan.digest,
        manifest_digest=plan.manifest_digest,
        policy_digest=None,
        ruleset_digest=None,
        scanner_versions=dict(sorted(versions.items())),
        started_at=started_at,
        finished_at=clock(),
        limits_used={"modules_run": modules_run},
        modules=final,
        report_digest=compute_report_digest(
            _stable_body(plan.digest, plan.manifest_digest, final, versions)
        ),
    )
    return unsealed.model_copy(update={"integrity": compute_seal(unsealed)})
