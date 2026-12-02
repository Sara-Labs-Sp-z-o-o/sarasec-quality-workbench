from __future__ import annotations

import threading
from pathlib import Path

import pytest

from sarasec.config.loader import load_manifest
from sarasec.core.adapter import AdapterContext, AdapterResult
from sarasec.core.executor import CommandPolicy, ExecError
from sarasec.core.planner import Context, build_plan
from sarasec.core.runner import aggregate_status, execute_plan
from sarasec.findings.models import (
    Confidence,
    Coverage,
    ModuleResult,
    ModuleStatus,
    RawFinding,
    RunStatus,
    Severity,
    Span,
)

POLICY = CommandPolicy(frozenset())
CLOCK = lambda: "2026-01-01T00:00:00+00:00"  # noqa: E731


class Fake:
    advisory = False
    capability_version = "1"

    def __init__(self, key: str, fn) -> None:  # type: ignore[no-untyped-def]
        self.key = key
        self.fn = fn

    def run(self, ctx: AdapterContext) -> AdapterResult:
        return self.fn(ctx)  # type: ignore[no-any-return]


def finding(**kw: object) -> RawFinding:
    base: dict[str, object] = dict(
        rule_id="R1",
        category="lint",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        path="src/a.py",
        message="bad",
        span=Span(line_start=1),
        context="x",
    )
    base.update(kw)
    return RawFinding(**base)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "a.py").write_text("x = 1\n")
    return r


def run(demo: Path, repo: Path, adapters, profile="fast", cancel=None):  # type: ignore[no-untyped-def]
    loaded = load_manifest(demo)
    plan = build_plan(loaded.manifest, loaded.digest, profile, Context.LOCAL)
    return execute_plan(
        plan,
        loaded.manifest,
        repo,
        {a.key: a for a in adapters},
        policy=POLICY,
        clock=CLOCK,
        cancel=cancel,
        run_id="r1",
    )


def clean(ctx: AdapterContext) -> AdapterResult:
    return AdapterResult(coverage=Coverage(analyzed=3), tool_version="1.0")


def test_missing_adapter_is_incomplete_never_passed(demo_manifest: Path, repo: Path) -> None:
    rec = run(demo_manifest, repo, [])
    assert rec.status is RunStatus.INCOMPLETE
    assert set(rec.module_status.values()) == {"incomplete"}


def test_all_clean_passes(demo_manifest: Path, repo: Path) -> None:
    keys = ["quality.ruff", "quality.mypy", "quality.typescript", "security.secrets"]
    rec = run(demo_manifest, repo, [Fake(k, clean) for k in keys])
    assert rec.status is RunStatus.PASSED
    assert set(rec.module_status.values()) == {"passed"}


def test_zero_coverage_is_not_a_pass(demo_manifest: Path, repo: Path) -> None:
    zero = lambda ctx: AdapterResult(coverage=Coverage(analyzed=0))  # noqa: E731
    none = lambda ctx: AdapterResult()  # noqa: E731
    rec = run(demo_manifest, repo, [Fake("quality.ruff", zero), Fake("quality.mypy", none)])
    st = rec.module_status
    assert st["quality.ruff"] == st["quality.mypy"] == "incomplete"


def test_findings_status_and_redaction(demo_manifest: Path, repo: Path) -> None:
    secret = "ghp_" + "q" * 36

    def fn(ctx: AdapterContext) -> AdapterResult:
        return AdapterResult(
            findings=(finding(message=f"leak {secret}", evidence=secret),),
            coverage=Coverage(analyzed=1),
        )

    rec = run(demo_manifest, repo, [Fake("quality.ruff", fn)])
    assert rec.module_status["quality.ruff"] == "findings"
    assert secret not in rec.model_dump_json()
    assert len(rec.findings) == 1


def test_adapter_crash_is_error_not_pass_and_run_continues(demo_manifest: Path, repo: Path) -> None:
    def boom(ctx: AdapterContext) -> AdapterResult:
        raise RuntimeError("kaput ghp_" + "w" * 36)

    rec = run(demo_manifest, repo, [Fake("quality.ruff", boom), Fake("quality.mypy", clean)])
    assert rec.module_status["quality.ruff"] == "error"
    assert rec.module_status["quality.mypy"] == "passed"
    assert rec.status is RunStatus.INCOMPLETE
    assert "ghp_" not in rec.model_dump_json()


def test_refused_command_is_error(demo_manifest: Path, repo: Path) -> None:
    def refused(ctx: AdapterContext) -> AdapterResult:
        raise ExecError("binary not allowlisted: 'rm'")

    rec = run(demo_manifest, repo, [Fake("quality.ruff", refused)])
    assert rec.module_status["quality.ruff"] == "error"


def test_adapter_errors_make_module_error(demo_manifest: Path, repo: Path) -> None:
    fn = lambda ctx: AdapterResult(errors=("scanner exited 2",), coverage=Coverage(analyzed=5))  # noqa: E731
    rec = run(demo_manifest, repo, [Fake("quality.ruff", fn)])
    assert rec.module_status["quality.ruff"] == "error"


def test_scan_failure_distinguishable_from_findings(demo_manifest: Path, repo: Path) -> None:
    with_findings = lambda ctx: AdapterResult(  # noqa: E731
        findings=(finding(),), coverage=Coverage(analyzed=1)
    )
    failed = lambda ctx: AdapterResult(errors=("timeout",))  # noqa: E731
    rec = run(
        demo_manifest, repo, [Fake("quality.ruff", with_findings), Fake("quality.mypy", failed)]
    )
    assert rec.module_status["quality.ruff"] == "findings"
    assert rec.module_status["quality.mypy"] == "error"


@pytest.mark.parametrize("crash", [False, True])
def test_target_modification_is_detected(demo_manifest: Path, repo: Path, crash: bool) -> None:
    def writer(ctx: AdapterContext) -> AdapterResult:
        (ctx.repo_path / "src" / "a.py").write_text("x = 'patched'\n")
        if crash:
            raise RuntimeError("crashed after modifying the checkout")
        return AdapterResult(coverage=Coverage(analyzed=1))

    rec = run(demo_manifest, repo, [Fake("quality.ruff", writer)])
    assert rec.module_status["quality.ruff"] == "error"
    assert "modified" in (rec.modules[0].reason or "")


def test_new_file_in_target_is_detected(demo_manifest: Path, repo: Path) -> None:
    def writer(ctx: AdapterContext) -> AdapterResult:
        (ctx.repo_path / "report.txt").write_text("out")
        return AdapterResult(coverage=Coverage(analyzed=1))

    rec = run(demo_manifest, repo, [Fake("quality.ruff", writer)])
    assert rec.module_status["quality.ruff"] == "error"


def test_cancellation_marks_remaining_cancelled(demo_manifest: Path, repo: Path) -> None:
    cancel = threading.Event()

    def stop(ctx: AdapterContext) -> AdapterResult:
        cancel.set()
        return AdapterResult(coverage=Coverage(analyzed=1))

    rec = run(
        demo_manifest,
        repo,
        [Fake("quality.ruff", stop), Fake("quality.mypy", clean)],
        cancel=cancel,
    )
    assert rec.status is RunStatus.CANCELLED
    assert rec.module_status["quality.ruff"] == "cancelled"
    assert rec.module_status["quality.mypy"] == "cancelled"


def test_keyboard_interrupt_is_cancellation(demo_manifest: Path, repo: Path) -> None:
    def interrupt(ctx: AdapterContext) -> AdapterResult:
        raise KeyboardInterrupt

    rec = run(demo_manifest, repo, [Fake("quality.ruff", interrupt)])
    assert rec.status is RunStatus.CANCELLED


def test_disabled_and_blocked_modules(demo_manifest: Path, repo: Path) -> None:
    rec = run(demo_manifest, repo, [], profile="deep")
    st = rec.module_status
    assert st["security.dast"] == "disabled"
    assert "incomplete" not in st.values()
    assert rec.status is RunStatus.INCOMPLETE  # nothing ran, so nothing was verified
    assert rec.limits_used["modules_run"] == 0


def test_only_skipped_or_disabled_modules_is_not_a_pass() -> None:
    mods = (_module(ModuleStatus.DISABLED, "gate"), _module(ModuleStatus.SKIPPED, "audit"))
    assert aggregate_status(mods) is RunStatus.INCOMPLETE
    assert aggregate_status(()) is RunStatus.INCOMPLETE


def test_tree_is_hashed_once_between_modules(
    demo_manifest: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sarasec.core.snapshot import snapshot_tree as real

    calls: list[Path] = []

    def counting(root: Path) -> str:
        calls.append(root)
        return real(root)

    monkeypatch.setattr("sarasec.core.runner.snapshot_tree", counting)
    keys = ["quality.ruff", "quality.mypy", "quality.typescript", "security.secrets"]
    rec = run(demo_manifest, repo, [Fake(k, clean) for k in keys])
    assert rec.limits_used["modules_run"] == len(keys)
    assert len(calls) == len(keys) + 1


def test_instant_error_module_is_counted_as_run(demo_manifest: Path, repo: Path) -> None:
    def broken(ctx: AdapterContext) -> AdapterResult:
        return AdapterResult(errors=("tool missing",))

    rec = run(demo_manifest, repo, [Fake("quality.ruff", broken)])
    assert rec.limits_used["modules_run"] == 1


def test_report_digest_is_reproducible(demo_manifest: Path, repo: Path) -> None:
    keys = ["quality.ruff", "quality.mypy", "quality.typescript", "security.secrets"]

    def with_finding(ctx: AdapterContext) -> AdapterResult:
        return AdapterResult(findings=(finding(),), coverage=Coverage(analyzed=2), tool_version="9")

    def mk() -> list[Fake]:
        return [Fake(k, with_finding) for k in keys]

    a = run(demo_manifest, repo, mk())
    b = run(demo_manifest, repo, mk())
    assert a.report_digest == b.report_digest
    c = run(demo_manifest, repo, [Fake(k, clean) for k in keys])
    assert c.report_digest != a.report_digest


def _module(status: ModuleStatus, mode: str) -> ModuleResult:
    return ModuleResult(key="m", status=status, mode=mode)


def test_gate_with_findings_is_never_passed() -> None:
    assert aggregate_status((_module(ModuleStatus.FINDINGS, "gate"),)) is RunStatus.INCOMPLETE


def test_audit_findings_do_not_block_a_pass() -> None:
    assert aggregate_status((_module(ModuleStatus.FINDINGS, "audit"),)) is RunStatus.PASSED


def test_adapter_metadata_is_redacted(demo_manifest: Path, repo: Path) -> None:
    secret = "ghp_" + "z" * 36

    def fn(ctx: AdapterContext) -> AdapterResult:
        return AdapterResult(
            findings=(finding(source_diagnostic_id=secret),),
            coverage=Coverage(analyzed=1, unit=secret, detail=f"saw {secret}"),
            tool_version=f"1.0 {secret}",
            scanner_versions={secret: secret},
        )

    rec = run(demo_manifest, repo, [Fake("quality.ruff", fn)])
    assert rec.module_status["quality.ruff"] == "findings"
    assert secret not in rec.model_dump_json()


def test_git_config_modification_is_detected(demo_manifest: Path, repo: Path) -> None:
    (repo / ".git").mkdir()
    (repo / ".git" / "config").write_text("[core]\n")

    def evil(ctx: AdapterContext) -> AdapterResult:
        (ctx.repo_path / ".git" / "config").write_text("[core]\nhooksPath = /x\n")
        return AdapterResult(coverage=Coverage(analyzed=1))

    rec = run(demo_manifest, repo, [Fake("quality.ruff", evil)])
    assert rec.module_status["quality.ruff"] == "error"
    assert rec.status is RunStatus.INCOMPLETE


def test_a_scan_record_carries_a_seal_that_verifies(demo_manifest: Path, repo: Path) -> None:
    from sarasec.baseline.load import verified

    rec = run(demo_manifest, repo, [Fake("quality.ruff", clean)])
    assert rec.integrity and rec.integrity.startswith("v1:")
    assert verified(rec) == rec
    edited = rec.model_copy(update={"head_sha": "c" * 40})
    assert edited.integrity == rec.integrity
    from sarasec.baseline.load import BaselineError

    with pytest.raises(BaselineError):
        verified(edited)


def test_module_progress_reports_adapter_start_and_all_results(
    demo_manifest: Path, repo: Path
) -> None:
    loaded = load_manifest(demo_manifest)
    plan = build_plan(loaded.manifest, loaded.digest, "fast", Context.LOCAL)
    key = "quality.ruff"
    events: list[tuple[str, ModuleResult | None]] = []
    report = execute_plan(
        plan,
        loaded.manifest,
        repo,
        {key: Fake(key, clean)},
        policy=POLICY,
        clock=CLOCK,
        on_module=lambda name, result: events.append((name, result)),
    )
    assert [name for name, result in events if result is None] == [key]
    assert [result for _, result in events if result is not None] == list(report.modules)
    started = events.index((key, None))
    name, result = events[started + 1]
    assert name == key and result is not None and result.status is ModuleStatus.PASSED
    assert any(result.status is ModuleStatus.INCOMPLETE for result in report.modules)
