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
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import batched, groupby
from pathlib import Path

from sarasec.bundle import BundleError, load_lock
from sarasec.config.loader import canonical_json
from sarasec.config.schema import Manifest
from sarasec.core.adapter import Adapter, AdapterContext, AdapterResult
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
from sarasec.plugins.adapter import PluginCheckAdapter
from sarasec.plugins.descriptor import CheckKind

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
    if record.only is not None:
        body["only"] = record.only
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


_ARTIFACT_CHECKS = frozenset(
    f"org.sarasec.quality/{name}"
    for name in (
        "changed_coverage",
        "coverage",
        "coverage_regression",
        "eslint",
        "performance_budget",
        "test_history",
        "tests",
        "typescript",
    )
)


def _entry_batches(
    plan: Plan, adapters: Mapping[str, Adapter], maximum: int, *, sandbox: bool
) -> Iterator[tuple[PlanEntry, ...]]:
    """Only adjacent, release-locked offline quality artifact readers may overlap."""
    quality_digest = None
    if sandbox and maximum > 1:
        try:
            quality_digest = next(
                (
                    package.digest
                    for package in load_lock()
                    if package.plugin_id == "org.sarasec.quality"
                ),
                None,
            )
        except BundleError:
            pass  # An unreadable release lock disables the parallel path.

    def eligible(entry: PlanEntry) -> bool:
        plugin = entry.plugin
        adapter = adapters.get(entry.key)
        return (
            quality_digest is not None
            and plugin is not None
            and plugin.package_digest == quality_digest
            and plugin.check_id in _ARTIFACT_CHECKS
            and entry.mode in {Mode.AUDIT.value, Mode.GATE.value}
            and entry.status is PlanStatus.PLANNED
            and not entry.network_active
            and type(adapter) is PluginCheckAdapter
            and adapter.registered.available
            and adapter.registered.plugin.digest == quality_digest
            and adapter.registered.check_id == plugin.check_id
            and adapter.registered.check.kind is CheckKind.DETERMINISTIC
            and not adapter.registered.check.permissions.network
            and adapter.grant is None
        )

    for parallel, entries in groupby(plan.entries, key=eligible):
        yield from batched(entries, maximum if parallel else 1)


@dataclass(frozen=True)
class _Invocation:
    result: AdapterResult | None
    failure: str | None = None
    duration_ms: int = 0


def _invoke_module(adapter: Adapter, ctx: AdapterContext) -> _Invocation:
    if ctx.cancel.is_set():
        return _Invocation(AdapterResult())
    started = time.monotonic()
    try:
        result = adapter.run(ctx)
    except ExecError as exc:
        return _Invocation(None, f"command refused: {redact(str(exc))}")
    except Exception as exc:  # an adapter crash cannot produce a clean result
        return _Invocation(None, f"adapter crashed: {type(exc).__name__}: {redact(str(exc))}")
    return _Invocation(result, duration_ms=int((time.monotonic() - started) * 1000))


def _module_result(
    entry: PlanEntry,
    adapter: Adapter,
    invocation: _Invocation,
    cancel: threading.Event,
    clock: Clock,
    versions: dict[str, str],
) -> ModuleResult:
    result = invocation.result
    if result is None:
        return _static_result(
            entry, ModuleStatus.ERROR, invocation.failure or "adapter returned no result"
        )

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
    return ModuleResult(
        key=entry.key,
        status=status,
        mode=entry.mode,
        reason=reason,
        engine=entry.engine,
        engine_version=tool_version,
        coverage=coverage,
        duration_ms=invocation.duration_ms,
        findings=findings,
        plugin=entry.plugin,
        sandbox=result.sandbox,
    )


def _run_checked(
    jobs: tuple[tuple[PlanEntry, Adapter], ...],
    manifest: Manifest,
    repo_path: Path,
    cancel: threading.Event,
    policy: CommandPolicy,
    clock: Clock,
    versions: dict[str, str],
    *,
    before: str | None,
    head_sha: str | None,
) -> tuple[tuple[ModuleResult, ...], str | None]:
    """Verify the checkout around one dispatch and publish in plan order."""

    def errors(reason: str) -> tuple[ModuleResult, ...]:
        return tuple(_static_result(entry, ModuleStatus.ERROR, reason) for entry, _ in jobs)

    if before is None:
        try:
            before = snapshot_tree(repo_path)
        except SnapshotError as exc:
            return errors(CHECKOUT_VERIFICATION_FAILED + redact(str(exc))), None

    def invoke(job: tuple[PlanEntry, Adapter]) -> _Invocation:
        entry, adapter = job
        ctx = AdapterContext(manifest, repo_path, entry, cancel, policy, head_sha=head_sha)
        return _invoke_module(adapter, ctx)

    invoked: tuple[_Invocation, ...]
    if len(jobs) == 1:
        invoked = (invoke(jobs[0]),)
    else:
        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            try:
                invoked = tuple(pool.map(invoke, jobs))
            except KeyboardInterrupt:
                cancel.set()
                raise
            except RuntimeError as exc:
                reason = f"could not dispatch offline checks: {redact(str(exc))}"
                invoked = tuple(_Invocation(None, reason) for _ in jobs)

    try:
        after = snapshot_tree(repo_path)
    except SnapshotError as exc:
        return errors(CHECKOUT_VERIFICATION_FAILED + redact(str(exc))), None
    if before != after:
        return errors(CHECKOUT_CHANGED), after
    return tuple(
        _module_result(entry, adapter, result, cancel, clock, versions)
        for (entry, adapter), result in zip(jobs, invoked, strict=True)
    ), after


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
    adapters = dict(adapters)
    modules: list[ModuleResult] = []
    versions: dict[str, str] = {}
    modules_run = 0
    tree_digest: str | None = None

    try:
        for batch in _entry_batches(
            plan, adapters, manifest.execution.max_parallel_checks, sandbox=policy.sandbox
        ):
            if len(batch) > 1:
                if on_module is not None:
                    for entry in batch:
                        if cancel.is_set():
                            break
                        on_module(entry.key, None)
                if cancel.is_set():
                    completed = tuple(
                        _static_result(entry, ModuleStatus.CANCELLED, "cancelled before start")
                        for entry in batch
                    )
                else:
                    jobs = tuple((entry, adapters[entry.key]) for entry in batch)
                    modules_run += len(jobs)
                    completed, tree_digest = _run_checked(
                        jobs,
                        manifest,
                        repo_path,
                        cancel,
                        policy,
                        clock,
                        versions,
                        before=tree_digest,
                        head_sha=head_sha,
                    )
                modules.extend(completed)
                if on_module is not None:
                    for result in completed:
                        try:
                            on_module(result.key, result)
                        except KeyboardInterrupt:
                            # The batch has finished. Publish its remaining outcomes.
                            cancel.set()
                continue
            (entry,) = batch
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
                (module,), tree_digest = _run_checked(
                    ((entry, adapter),),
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
    status = aggregate_status(final)
    if plan.only is not None and status is RunStatus.PASSED:
        status = RunStatus.INCOMPLETE
    unsealed = RunRecord(
        run_id=run_id,
        target_id=plan.target_id,
        repository=manifest.target.repository,
        head_sha=head_sha,
        base_sha=base_sha,
        context=plan.context.value,
        profile=plan.profile,
        status=status,
        only=plan.only,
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
