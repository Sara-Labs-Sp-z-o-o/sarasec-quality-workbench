"""Run launcher delegates to the shared runner and persists truthful results."""

import os
import subprocess
import threading
from pathlib import Path

import pytest
from tui_render_support import render_text

from sarasec.baseline.load import BaselineError, ComparisonFiles
from sarasec.config.loader import load_manifest
from sarasec.config.schema import Manifest
from sarasec.core.planner import Context, Plan, build_plan
from sarasec.core.runner import ModuleProgress
from sarasec.core.store import Store
from sarasec.findings.models import RunRecord, RunStatus
from sarasec.plugins.registry import PluginRegistry
from sarasec.tui.run import _checkout_state, run_local_plan


def _git_checkout(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "checkout"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "tracked.txt").write_text("test\n", encoding="utf-8")
    subprocess.run(["git", "add", "tracked.txt"], cwd=repo, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "initial",
        ],
        cwd=repo,
        check=True,
    )
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    return repo, sha


def test_observing_the_checkout_does_not_refresh_its_git_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_OPTIONAL_LOCKS", "1")
    repo, revision = _git_checkout(tmp_path)
    source = repo / "tracked.txt"
    stat = source.stat()
    os.utime(source, ns=(stat.st_atime_ns, stat.st_mtime_ns - 10_000_000_000))
    index = repo / ".git" / "index"
    before = index.read_bytes(), index.stat().st_mtime_ns

    assert _checkout_state(repo) == (revision, "clean")
    assert (index.read_bytes(), index.stat().st_mtime_ns) == before

    source.write_text("updated\n", encoding="utf-8")
    assert _checkout_state(repo) == (revision, "dirty")
    assert (index.read_bytes(), index.stat().st_mtime_ns) == before


def test_local_run_persists_incomplete_result_without_adapters(tmp_path: Path) -> None:
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    record = run_local_plan(
        plan, loaded.manifest, PluginRegistry(), store, tmp_path, threading.Event()
    )
    assert record.status is RunStatus.INCOMPLETE
    assert record.verdict is not None and record.verdict.baseline.state == "none"
    stored = store.get_run(record.run_id)
    assert stored is not None and stored.report_digest == record.report_digest


@pytest.mark.parametrize("condition", ["clean", "dirty", "mismatch"])
def test_local_run_records_and_seals_checkout_provenance(tmp_path: Path, condition: str) -> None:
    from sarasec.baseline.load import unusable_reason, verified

    repo, revision = _git_checkout(tmp_path)
    if condition == "dirty":
        (repo / "tracked.txt").write_text("changed\n", encoding="utf-8")
    declared = "other-revision" if condition == "mismatch" else revision
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    record = run_local_plan(
        plan, loaded.manifest, PluginRegistry(), store, repo, threading.Event(), head_sha=declared
    )
    assert record.checkout is not None
    assert record.checkout.observed_head == revision
    assert record.checkout.state_before == ("dirty" if condition == "dirty" else "clean")
    assert record.checkout.state_after == record.checkout.state_before
    assert record.checkout.revision_matches is (condition != "mismatch")
    stored = store.get_run(record.run_id)
    assert stored == record
    assert verified(record) == record
    next_run = record.model_copy(update={"base_sha": declared})
    reason = unusable_reason(record, next_run)
    assert (reason is None) is (condition == "clean")
    altered = record.model_copy(
        update={"checkout": record.checkout.model_copy(update={"state_before": "unknown"})}
    )
    with pytest.raises(BaselineError, match="integrity seal"):
        verified(altered)


def test_local_run_uses_verified_matching_stored_baseline(tmp_path: Path) -> None:
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    registry = PluginRegistry()
    repo, revision = _git_checkout(tmp_path)
    baseline = run_local_plan(
        plan,
        loaded.manifest,
        registry,
        store,
        repo,
        threading.Event(),
        head_sha=revision,
    )

    record = run_local_plan(
        plan,
        loaded.manifest,
        registry,
        store,
        repo,
        threading.Event(),
        baseline=baseline,
        baseline_source=f"run {baseline.run_id}",
        base_sha=revision,
        head_sha="head-revision",
    )

    assert record.verdict is not None
    assert record.verdict.baseline.state == "used"
    assert record.verdict.baseline.source == f"run {baseline.run_id}"
    assert record.verdict.baseline.base_sha == revision
    assert store.get_run(record.run_id) == record


def test_single_check_report_is_not_offered_or_accepted_as_tui_baseline(tmp_path: Path) -> None:
    from sarasec.tui.run import RunScreen

    repo, revision = _git_checkout(tmp_path)
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    registry = PluginRegistry()
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL, registry)
    store = Store(tmp_path / "state")
    report = run_local_plan(
        plan.select_check(plan.entries[0].key),
        loaded.manifest,
        registry,
        store,
        repo,
        threading.Event(),
        head_sha=revision,
    )

    screen = RunScreen(plan, loaded.manifest, registry, store, checkout=repo)
    _, choices, _ = screen._read_baselines()
    assert report.run_id not in choices
    with pytest.raises(BaselineError, match="single-check diagnostic report"):
        screen._validate_baseline(report)


@pytest.mark.parametrize(
    ("base_sha", "integrity", "head_sha", "message"),
    [
        (None, None, "base-revision", "Enter the base revision"),
        ("wrong-revision", None, "base-revision", "not base revision"),
        ("base-revision", "invalid-seal", "base-revision", "integrity seal"),
        ("base-revision", None, None, "does not record the revision"),
    ],
)
def test_invalid_baseline_setup_fails_before_creating_a_run(
    tmp_path: Path,
    base_sha: str | None,
    integrity: str | None,
    head_sha: str | None,
    message: str,
) -> None:
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    baseline = run_local_plan(
        plan,
        loaded.manifest,
        PluginRegistry(),
        store,
        tmp_path,
        threading.Event(),
        head_sha=head_sha,
    )
    updates = {}
    if integrity is not None:
        updates["integrity"] = integrity
    selected = baseline.model_copy(update=updates) if updates else baseline
    original_count = len(store.list_runs())

    with pytest.raises((ValueError, BaselineError), match=message):
        run_local_plan(
            plan,
            loaded.manifest,
            PluginRegistry(),
            store,
            tmp_path,
            threading.Event(),
            baseline=selected,
            base_sha=base_sha,
        )

    assert len(store.list_runs()) == original_count


def test_local_run_rejects_missing_repository_before_creating_a_run(tmp_path: Path) -> None:
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    with pytest.raises(ValueError, match="existing repository"):
        run_local_plan(
            plan, loaded.manifest, PluginRegistry(), store, tmp_path / "missing", threading.Event()
        )
    assert not store.path.exists()


async def test_plan_run_requires_checkout_and_shows_stored_result(tmp_path: Path) -> None:
    from textual.widgets import Button, Input, Static

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.plan import PlanScreen
    from sarasec.tui.run import RunScreen, _current_revision

    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    repo = tmp_path / "checkout"
    repo.mkdir()
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 10)) as pilot:
        await pilot.press("down", "enter", "p")
        assert isinstance(app.screen, PlanScreen)
        await pilot.press("r")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        assert "f" not in app.active_bindings
        for _ in range(50):
            if screen.ready:
                break
            await pilot.pause(0.1)
        assert screen.ready
        assert screen.query_one("#run-repo", Input).value == str(Path.cwd().resolve())
        revision = _current_revision(Path.cwd())
        if revision is not None:
            assert screen.query_one("#run-head", Input).value == revision
        screen.query_one("#run-repo", Input).value = ""
        await pilot.press("q")
        assert screen.query_one("#run-repo", Input).value == "q"
        screen.query_one("#run-repo", Input).value = ""
        assert "Start run" in str(screen.query_one("#run-start", Button).label)
        await pilot.press("ctrl+enter")
        assert "Enter a checkout" in str(screen.query_one("#run-status", Static).render())
        assert not store.list_runs()
        screen.query_one("#run-repo", Input).value = str(repo)
        await pilot.press("enter")
        await pilot.pause()
        assert not screen.running and not store.list_runs()
        screen.query_one("#run-start", Button).focus()
        await pilot.press("enter")
        for _ in range(50):
            if screen.finished:
                break
            await pilot.pause(0.1)
        assert screen.finished and not screen.running
        assert "incomplete" in str(screen.query_one("#run-status", Static).render())
        details = render_text(screen.query_one("#run-result", Static).content)
        assert "quality.ruff" in details and "incomplete" in details
        assert "Coverage" in details and "OTHER POLICY NOTES" in details
        assert "no adapter installed" in details
        assert "quality.ruff: incomplete" not in details
        await pilot.pause()
        assert "incomplete" in app.export_screenshot()
        assert "Policy incomplete" in str(screen.query_one("#run-status", Static).render())
        assert screen.record is not None and screen.record.verdict is not None
        assert screen.record.verdict.baseline.state == "none"
        assert len(store.list_runs()) == 1
        assert "f" in app.active_bindings
        await pilot.press("f")
        from sarasec.tui.findings import ResultsScreen

        assert isinstance(app.screen, ResultsScreen)
        await pilot.press("escape", "escape")
        assert isinstance(app.screen, PlanScreen)


@pytest.mark.parametrize("baseline_origin", ["stored", "exported"])
async def test_tui_and_cli_apply_the_same_baseline_diff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, baseline_origin: str
) -> None:
    from datetime import date
    from functools import partial

    from textual.widgets import Collapsible, Input, Select, Static
    from typer.testing import CliRunner

    from sarasec.cli.app import app as cli_app
    from sarasec.core.adapter import AdapterContext, AdapterResult
    from sarasec.findings.models import Confidence, Coverage, RawFinding, Severity, Span
    from sarasec.policy import evaluate
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    class Scanner:
        key = "quality.ruff"
        capability_version = "1"
        advisory = False

        def run(self, ctx: AdapterContext) -> AdapterResult:
            return AdapterResult(
                findings=(
                    RawFinding(
                        rule_id="E501",
                        category="lint",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        path="tracked.txt",
                        span=Span(line_start=1),
                        message="synthetic finding",
                        context="synthetic finding",
                    ),
                ),
                coverage=Coverage(analyzed=1),
                tool_version="1",
            )

    def adapters() -> dict[str, Scanner]:
        return {Scanner.key: Scanner()}

    policy_at_fixed_date = partial(evaluate, today=date(2026, 1, 1))
    monkeypatch.setattr("sarasec.tui.run.evaluate", policy_at_fixed_date)
    monkeypatch.setattr("sarasec.cli.app.evaluate", policy_at_fixed_date)
    monkeypatch.setattr("sarasec.tui.run.default_adapters", adapters)
    monkeypatch.setattr("sarasec.cli.app.default_adapters", adapters)
    repo, base_sha = _git_checkout(tmp_path)
    path = tmp_path / "manifest.yaml"
    path.write_text(
        """\
schema_version: 1
target: {id: demo, repository: example-org/demo, languages: [python]}
profiles: {standard: [quality.ruff]}
checks: {quality: {ruff: {mode: gate}}}
""",
        encoding="utf-8",
    )
    loaded = load_manifest(path)
    registry = PluginRegistry()
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL, registry)
    store = Store(tmp_path / "state")
    monkeypatch.setenv("SARASEC_HOME", str(store.home))
    baseline = run_local_plan(
        plan, loaded.manifest, registry, store, repo, threading.Event(), head_sha=base_sha
    )
    baseline_file = tmp_path / "base.json"
    baseline_file.write_text(baseline.model_dump_json(), encoding="utf-8")
    (repo / "tracked.txt").write_text("replacement\n", encoding="utf-8")
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qam",
            "change",
        ],
        cwd=repo,
        check=True,
    )
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    diff = tmp_path / "change.diff"
    diff.write_bytes(
        subprocess.check_output(
            ["git", "diff", "--no-color", "-U0", "-M", base_sha, head], cwd=repo
        )
    )
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 14)) as pilot:
        screen = RunScreen(plan, loaded.manifest, registry, store, checkout=repo)
        await app.push_screen(screen)
        await _until(pilot, lambda: screen.ready, "run setup")
        stored = screen.query_one("#run-baseline", Select)
        stored.value = baseline.run_id
        base_input = screen.query_one("#run-base", Input)
        await _until(pilot, lambda: base_input.value == base_sha, "selected baseline revision")
        comparison_files = screen.query_one("#run-comparison", Collapsible)
        head_input = screen.query_one("#run-head", Input)
        head_input.focus()
        await _until(pilot, lambda: head_input.has_focus, "head field focus")
        await pilot.press("tab")
        await _until(
            pilot,
            lambda: app.focused is not None and app.focused.parent is comparison_files,
            "comparison section title focus",
        )
        await pilot.press("enter")
        await _until(pilot, lambda: not comparison_files.collapsed, "comparison files to expand")
        await pilot.press("tab")
        baseline_input = screen.query_one("#run-baseline-file", Input)
        await _until(pilot, lambda: baseline_input.has_focus, "baseline file focus")
        run_status = screen.query_one("#run-status", Static)
        if baseline_origin == "exported":
            baseline_input.value = str(baseline_file)
            await pilot.press("ctrl+enter")
            await _until(
                pilot,
                lambda: "Choose a stored baseline" in str(run_status.render()),
                "duplicate baseline validation",
            )
            manually_entered = "b" * 40
            base_input.value = manually_entered
            stored.value = ""
            baseline_info = screen.query_one("#run-baseline-info", Static)
            await _until(
                pilot,
                lambda: "Baseline file selected" in str(baseline_info.render()),
                "exported baseline selection",
            )
            assert base_input.value == manually_entered
            stored.value = baseline.run_id
            await _until(pilot, lambda: base_input.value == base_sha, "reset to stored baseline")
            stored.value = ""
            await _until(pilot, lambda: not base_input.value, "clear the prior automatic base")
            baseline_input.focus()
            await _until(pilot, lambda: baseline_input.has_focus, "baseline file focus")
        await pilot.press("tab")
        diff_input = screen.query_one("#run-diff", Input)
        await _until(pilot, lambda: diff_input.has_focus, "diff file focus")
        diff_input.value = str(tmp_path / "absent.diff")
        await pilot.press("ctrl+enter")
        await _until(
            pilot, lambda: "cannot read diff" in str(run_status.render()), "diff validation"
        )
        assert len(store.list_runs()) == 1

        diff_input.value = str(diff)
        await pilot.press("ctrl+enter")
        await _until(pilot, lambda: screen.finished, "comparison run")
        assert screen.record is not None, str(run_status.render())
        assert screen.record.status is RunStatus.POLICY_FAILED
        verdict = screen.record.verdict
        assert verdict is not None and verdict.blocking[0].occurrences_replaced

    result = CliRunner().invoke(
        cli_app,
        [
            "run",
            "--manifest",
            str(path),
            "--repo",
            str(repo),
            "--head",
            head,
            "--base",
            base_sha,
            "--baseline",
            str(baseline_file) if baseline_origin == "exported" else baseline.run_id,
            "--diff",
            str(diff),
            "--json",
        ],
    )
    assert result.exit_code == 1, result.output
    cli_record = RunRecord.model_validate_json(result.output)
    assert cli_record.plan_digest == screen.record.plan_digest == plan.digest
    assert cli_record.head_sha == screen.record.head_sha == head
    assert cli_record.base_sha == screen.record.base_sha == base_sha
    assert cli_record.verdict == verdict


@pytest.mark.parametrize("open_help", [False, True])
async def test_leaving_run_setup_during_comparison_load_is_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, open_help: bool
) -> None:
    from sarasec.tui.app import HelpScreen, WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    started, release = threading.Event(), threading.Event()

    def blocked_load(diff: Path | None, renames: Path | None) -> ComparisonFiles:
        started.set()
        assert release.wait(10)
        return ComparisonFiles(None, {})

    monkeypatch.setattr("sarasec.tui.run.load_comparison_files", blocked_load)
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test() as pilot:
        screen = RunScreen(plan, loaded.manifest, PluginRegistry(), store, checkout=tmp_path)
        await app.push_screen(screen)
        await _until(pilot, lambda: screen.ready, "run setup")
        await pilot.press("ctrl+enter")
        try:
            await _until(pilot, started.is_set, "comparison file load")
            if open_help:
                await pilot.press("question_mark")
                assert isinstance(app.screen, HelpScreen)
            else:
                await pilot.press("escape")
                assert app.screen is not screen
        finally:
            release.set()
        if open_help:
            await _until(pilot, lambda: not screen.preparing, "reset covered setup")
            await pilot.press("escape")
            assert app.screen is screen and not screen.query_one("#run-start").disabled
        await pilot.pause()
        assert not screen.running and not store.list_runs()


async def test_run_screen_selects_and_validates_target_scoped_baseline(tmp_path: Path) -> None:
    from textual.widgets import Input, Select, Static

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    repo, revision = _git_checkout(tmp_path)
    baseline = run_local_plan(
        plan,
        loaded.manifest,
        PluginRegistry(),
        store,
        repo,
        threading.Event(),
        head_sha=revision,
    )
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "p", "r")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        for _ in range(50):
            if screen.ready:
                break
            await pilot.pause(0.1)
        assert screen.ready
        selector = screen.query_one("#run-baseline", Select)
        for _ in range(50):
            if baseline.run_id in screen.baselines:
                break
            await pilot.pause(0.1)
        assert baseline.run_id in screen.baselines
        selector.value = baseline.run_id
        screen.query_one("#run-head", Input).value = "head-revision"
        await pilot.pause()
        assert "Manually entered head is unverified" in str(
            screen.query_one("#run-head-info", Static).render()
        )
        assert screen.query_one("#run-base", Input).value == revision
        assert "Declared base matches" in str(
            screen.query_one("#run-baseline-info", Static).render()
        )
        screen.query_one("#run-repo", Input).value = str(repo)
        await pilot.press("ctrl+enter")
        for _ in range(50):
            if screen.finished:
                break
            await pilot.pause(0.1)
        assert screen.finished and screen.record is not None
        assert screen.record.verdict is not None
        assert screen.record.verdict.baseline.state == "used"
        assert screen.record.verdict.baseline.source == f"run {baseline.run_id}"
        assert "Policy incomplete" in str(screen.query_one("#run-status", Static).render())


@pytest.mark.parametrize("failure", ["missing", "corrupt", "wrong_target"])
async def test_selected_baseline_is_revalidated_before_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    from textual.widgets import Input, Select, Static

    from sarasec.core.runner import compute_seal
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    baseline = run_local_plan(
        plan, loaded.manifest, PluginRegistry(), store, tmp_path, threading.Event(), head_sha="base"
    )
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "r")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        for _ in range(50):
            if screen.ready:
                break
            await pilot.pause(0.1)
        assert baseline.run_id in screen.baselines
        screen.query_one("#run-baseline", Select).value = baseline.run_id
        await pilot.pause()
        screen.query_one("#run-repo", Input).value = str(tmp_path)
        replacement = None
        if failure == "corrupt":
            replacement = baseline.model_copy(update={"integrity": "invalid"})
        elif failure == "wrong_target":
            replacement = baseline.model_copy(update={"repository": "different"})
            replacement = replacement.model_copy(update={"integrity": compute_seal(replacement)})
        monkeypatch.setattr(store, "get_run", lambda _: replacement)
        await pilot.press("ctrl+enter")
        for _ in range(50):
            if not screen.preparing:
                break
            await pilot.pause(0.1)
        assert "Cannot start:" in str(screen.query_one("#run-status", Static).render())
        assert not screen.running and not screen.finished
        assert len(store.list_runs()) == 1


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("state_before", "dirty"),
        ("state_after", "unknown"),
        ("revision_matches", False),
        ("head_after", "different"),
    ],
)
async def test_unusable_checkout_baseline_cannot_start_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str, value: object
) -> None:
    from textual.widgets import Input, Select, Static

    from sarasec.core.runner import compute_seal
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    repo, revision = _git_checkout(tmp_path)
    baseline = run_local_plan(
        plan, loaded.manifest, PluginRegistry(), store, repo, threading.Event(), head_sha=revision
    )
    assert baseline.checkout is not None
    checkout = baseline.checkout.model_copy(update={field: value})
    baseline = baseline.model_copy(update={"checkout": checkout})
    baseline = baseline.model_copy(update={"integrity": compute_seal(baseline)})
    store.save_run(baseline)

    def must_not_execute(*args: object, **kwargs: object) -> None:
        pytest.fail("An invalid baseline must not start a scan")

    monkeypatch.setattr("sarasec.tui.run.execute_plan", must_not_execute)
    with pytest.raises(
        BaselineError, match="checkout was dirty or its revision could not be verified"
    ):
        run_local_plan(
            plan,
            loaded.manifest,
            PluginRegistry(),
            store,
            repo,
            threading.Event(),
            baseline=baseline,
            base_sha=revision,
        )
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "r")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        for _ in range(50):
            if screen.ready:
                break
            await pilot.pause(0.1)
        assert baseline.run_id in screen.baselines
        screen.query_one("#run-baseline", Select).value = baseline.run_id
        await pilot.pause()
        screen.query_one("#run-repo", Input).value = str(repo)
        await pilot.press("ctrl+enter")
        for _ in range(50):
            if not screen.preparing:
                break
            await pilot.pause(0.1)
        assert "checkout was dirty or its revision could not be verified" in str(
            screen.query_one("#run-status", Static).render()
        )
        assert not screen.running and not screen.finished
        assert len(store.list_runs()) == 1


async def test_invalid_baseline_load_is_visible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from textual.widgets import Static

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    baseline = run_local_plan(
        plan, loaded.manifest, PluginRegistry(), store, tmp_path, threading.Event()
    )
    corrupt = baseline.model_copy(update={"integrity": "invalid"})
    monkeypatch.setattr(store, "get_run", lambda _: corrupt)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "r")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        for _ in range(50):
            if screen.ready:
                break
            await pilot.pause(0.1)
        assert not screen.baselines
        assert "1 stored run(s) excluded" in str(
            screen.query_one("#run-baseline-info", Static).render()
        )


async def test_baseline_store_failure_is_visible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from textual.widgets import Static

    from sarasec.core.store import StoreError
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )

    def fail(*args: object, **kwargs: object) -> None:
        raise StoreError("synthetic load failure")

    monkeypatch.setattr(store, "list_runs", fail)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await _until(
            pilot,
            lambda: bool(app.query("#targets ListItem")) and app.query_one("#targets").has_focus,
            "the target list to be ready",
        )
        await pilot.press("down", "enter")
        await _until(pilot, lambda: app.selected_target is not None, "selection to be set")
        await pilot.press("r")
        await _until(pilot, lambda: isinstance(app.screen, RunScreen), "the run screen")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        for _ in range(50):
            if screen.ready:
                break
            await pilot.pause(0.1)
        assert "Could not load stored runs: synthetic load failure" in str(
            screen.query_one("#run-baseline-info", Static).render()
        )


async def test_policy_blocking_run_is_persisted_and_displayed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from policy_support import finding, module, record, sealed
    from textual.widgets import Input, Select, Static

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    target, repository = loaded.manifest.target.id, loaded.manifest.target.repository
    baseline = sealed(record(module(), head="base", target=target, repository=repository))
    store.save_run(baseline)
    scan = sealed(
        record(
            module(findings=(finding("new"),)), base="base", target=target, repository=repository
        )
    )
    scan = scan.model_copy(update={"run_id": "new-run"})
    monkeypatch.setattr("sarasec.tui.run.execute_plan", lambda *args, **kwargs: scan)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "r")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        for _ in range(50):
            if screen.ready:
                break
            await pilot.pause(0.1)
        screen.query_one("#run-baseline", Select).value = baseline.run_id
        await pilot.pause()
        screen.query_one("#run-repo", Input).value = str(tmp_path)
        await pilot.press("ctrl+enter")
        for _ in range(100):
            if screen.finished:
                break
            await pilot.pause(0.1)
        assert screen.record is not None and screen.record.status is RunStatus.POLICY_FAILED
        assert screen.record.verdict is not None and screen.record.verdict.blocking
        assert store.get_run(screen.record.run_id) == screen.record
        assert "policy" in str(screen.query_one("#run-status", Static).render()).lower()


async def test_run_setup_enter_and_down_follow_form_order(tmp_path: Path) -> None:
    from textual.widgets import Button, Input, Select

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "r")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        for _ in range(50):
            if screen.ready:
                break
            await pilot.pause(0.1)

        repo = screen.query_one("#run-repo", Input)
        baseline = screen.query_one("#run-baseline", Select)
        base = screen.query_one("#run-base", Input)
        head = screen.query_one("#run-head", Input)
        start = screen.query_one("#run-start", Button)
        assert repo.has_focus
        assert start.variant == "default"

        await pilot.press("enter")
        assert baseline.has_focus and not baseline.expanded
        assert not screen.running and not store.list_runs()
        await pilot.press("enter")
        await pilot.pause()
        assert baseline.expanded
        await pilot.press("escape")
        await pilot.press("down")
        assert base.has_focus
        await pilot.press("down")
        assert head.has_focus
        await pilot.press("down")
        assert start.has_focus

        await pilot.press("up")
        assert head.has_focus
        await pilot.press("enter")
        assert start.has_focus


async def test_main_screen_runs_selected_target_without_opening_plan_preview(
    tmp_path: Path,
) -> None:
    from textual.widgets import Button, Select

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter")
        run_button = app.query_one("#run-target", Button)
        profile = app.query_one("#profile", Select)
        assert not run_button.disabled
        assert run_button.variant == "default"
        assert profile.has_focus and not profile.expanded
        await pilot.press("down")
        assert run_button.has_focus and not profile.expanded
        await pilot.press("up")
        assert profile.has_focus
        await pilot.press("enter")
        await pilot.pause()
        assert profile.expanded
        await pilot.press("escape")
        await pilot.press("down", "enter")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        for _ in range(50):
            if screen.ready:
                break
            await pilot.pause(0.1)
        assert screen.ready
        await pilot.press("escape")
        await pilot.press("r")
        assert isinstance(app.screen, RunScreen)
        await pilot.press("escape")
        assert not isinstance(app.screen, RunScreen)
        await pilot.click("#run-target")
        assert isinstance(app.screen, RunScreen)
        final = app.screen
        for _ in range(50):  # let the last screen finish loading before the app shuts down
            if final.ready:
                break
            await pilot.pause(0.1)
        assert final.ready


async def test_running_screen_requests_cancellation_and_waits_for_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from policy_support import module, record, sealed
    from textual.widgets import Input, Static

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.findings import HistoryScreen, ResultsScreen
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    previous = sealed(
        record(
            module(),
            target=loaded.manifest.target.id,
            repository=loaded.manifest.target.repository,
        )
    )
    store.save_run(previous)
    repo = tmp_path / "checkout"
    repo.mkdir()
    started = threading.Event()
    real_run = run_local_plan

    def wait_for_cancel(
        plan: Plan,
        manifest: Manifest,
        registry: PluginRegistry,
        store: Store,
        repo: Path,
        cancel: threading.Event,
        *,
        baseline: RunRecord | None = None,
        baseline_source: str | None = None,
        head_sha: str | None = None,
        base_sha: str | None = None,
        comparison: ComparisonFiles | None = None,
        confirmed_health_plan: str | None = None,
        on_module: ModuleProgress | None = None,
    ) -> RunRecord:
        assert on_module is not None
        on_module("quality.ruff", None)
        started.set()
        assert cancel.wait(20)
        return real_run(
            plan,
            manifest,
            registry,
            store,
            repo,
            cancel,
            baseline=baseline,
            baseline_source=baseline_source,
            head_sha=head_sha,
            base_sha=base_sha,
            comparison=comparison,
            confirmed_health_plan=confirmed_health_plan,
            on_module=on_module,
        )

    monkeypatch.setattr("sarasec.tui.run.run_local_plan", wait_for_cancel)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter", "p", "r")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        for _ in range(50):
            if screen.ready:
                break
            await pilot.pause(0.1)
        assert screen.ready
        assert screen.query_one("#run-shortcuts").region.height == 3
        assert not screen.query("#run-key-cancel")
        screen.query_one("#run-repo", Input).value = str(repo)
        await pilot.press("ctrl+enter")
        for _ in range(30):
            if started.is_set():
                break
            await pilot.pause(0.1)
        assert started.is_set() and screen.running
        monitor = screen.query_one("#run-progress", Static)
        for _ in range(30):
            if "Running: quality.ruff" in str(monitor.render()):
                break
            await pilot.pause(0.1)
        assert monitor.display and "Running: quality.ruff" in str(monitor.render())
        await pilot.press("h")
        await _until(
            pilot,
            lambda: isinstance(app.screen, HistoryScreen) and previous.run_id in app.screen.run_ids,
            "the previous run in history",
        )
        await pilot.press("enter")
        await _until(
            pilot,
            lambda: isinstance(app.screen, ResultsScreen) and app.screen.record == previous,
            "the previous results while the current run is active",
        )
        assert screen.running and not screen.cancel_event.is_set()
        await pilot.press("escape")
        await _until(pilot, lambda: isinstance(app.screen, HistoryScreen), "return to history")
        await pilot.press("escape")
        await _until(pilot, lambda: app.screen is screen, "return to the live run")
        await _until(
            pilot,
            lambda: any(
                key.display and key.is_on_screen for key in screen.query("#run-key-cancel")
            ),
            "the cancel shortcut to be visible",
        )
        assert "f" not in app.active_bindings
        await pilot.press("escape", "q")
        assert app.screen is screen and app.is_running
        assert "active" in str(screen.query_one("#run-status", Static).render())
        await _until(
            pilot,
            lambda: any(
                key.display and key.visible and key.is_on_screen
                for key in screen.query("#run-key-activity")
            ),
            "the activity shortcut to be clickable",
        )
        assert await pilot.click("#run-key-activity")
        activity = screen.query_one("#run-activity", Static)
        assert activity.display and "Started: quality.ruff" in str(activity.render())
        assert not monitor.display
        search = screen.query_one("#run-activity-filter", Input)
        await pilot.press("slash")
        assert screen.focused is search
        search.value = "CANCEL"
        await _until(pilot, lambda: "0 matches" in str(activity.render()), "filtered activity")
        assert "Started: quality.ruff" not in str(activity.render())
        await pilot.press("ctrl+x")
        for _ in range(50):
            if screen.finished:
                break
            await pilot.pause(0.1)
        assert screen.finished and screen.cancel_event.is_set()
        await pilot.press("enter")
        await _until(
            pilot,
            lambda: (
                not screen.query("#run-key-cancel")
                and any(key.display for key in screen.query("#run-key-results"))
            ),
            "the finished run's shortcuts",
        )
        assert not monitor.display
        timeline = str(activity.render())
        assert "Cancellation requested" in timeline and "Run cancelled · report saved" in timeline
        assert timeline.index("Cancellation requested") < timeline.index("report saved")
        assert "Started: quality.ruff" not in timeline
        search.value = ""
        await _until(
            pilot, lambda: "Started: quality.ruff" in str(activity.render()), "unfiltered activity"
        )
        await pilot.press("escape")
        assert app.screen_stack[-1] is screen and not activity.display
        assert screen.query_one("#run-result", Static).display
        assert "cancelled" in str(screen.query_one("#run-status", Static).render())
        assert screen.record is not None and screen.record.status is RunStatus.CANCELLED
        assert screen.record.verdict is not None
        assert screen.record.verdict.status is RunStatus.CANCELLED
        assert store.get_run(screen.record.run_id) == screen.record
        assert store.get_run(previous.run_id) == previous


async def test_progress_keeps_other_checks_active_after_a_partial_failure(tmp_path: Path) -> None:
    from time import monotonic

    from textual.widgets import Static

    from sarasec.findings.models import Coverage, ModuleResult, ModuleStatus
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        screen = RunScreen(plan, loaded.manifest, PluginRegistry(), store)
        await app.push_screen(screen)
        await _until(pilot, lambda: screen.ready, "run setup")
        screen.running = True
        screen.run_started_at = monotonic()
        progress = screen.query_one("#run-progress", Static)

        def rendered() -> str:
            return render_text(progress.content, width=80)

        screen._post_progress("quality.tests", None)
        screen._post_progress("quality.coverage", None)
        await _until(
            pilot,
            lambda: "Running: quality.coverage, quality.tests" in rendered(),
            "both artifact readers to show as active",
        )
        failed = ModuleResult(
            key="quality.coverage", mode="audit", status=ModuleStatus.ERROR, reason="bad artifact"
        )
        screen._post_progress(failed.key, failed)
        await _until(
            pilot, lambda: "Running: quality.tests" in rendered(), "remaining active check"
        )
        assert "quality.coverage, quality.tests" not in rendered()
        assert "quality.coverage" in rendered() and "error" in rendered()

        passed = ModuleResult(
            key="quality.tests",
            mode="audit",
            status=ModuleStatus.PASSED,
            coverage=Coverage(analyzed=1, unit="test cases"),
        )
        screen._post_progress(passed.key, passed)
        await _until(pilot, lambda: "passed" in rendered(), "passing outcome")
        assert "Running:" not in rendered()
        assert "error" in rendered()
        assert tuple(screen.recent_results) == (failed, passed)


async def test_progress_burst_preserves_every_activity_event_before_finish(tmp_path: Path) -> None:
    from time import monotonic

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunFinished, RunScreen

    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    registry = PluginRegistry()
    record = run_local_plan(plan, loaded.manifest, registry, store, tmp_path, threading.Event())
    assert len(record.modules) > 1

    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        screen = RunScreen(plan, loaded.manifest, registry, store)
        await app.push_screen(screen)
        screen.running = True
        screen.run_started_at = monotonic()

        def publish() -> None:
            for module in record.modules:
                screen._post_progress(module.key, None)
                screen._post_progress(module.key, module)
            screen.post_message(RunFinished(record, None))

        # Queue the entire burst from another thread before letting Textual drain it.
        publisher = threading.Thread(target=publish)
        publisher.start()
        publisher.join(timeout=5)
        assert not publisher.is_alive()
        assert screen.processed == 0 and not screen.finished

        for _ in range(50):
            if screen.finished:
                break
            await pilot.pause(0.1)
        assert screen.finished and screen.record == record
        assert screen.processed == len(record.modules)
        assert not screen.active_checks
        assert tuple(screen.recent_results) == record.modules[-5:]

        activity = [line.plain.split("  ", 1)[1] for line in screen.activity]
        assert len(activity) == 2 * len(record.modules) + 1
        for index, module in enumerate(record.modules):
            assert activity[2 * index] == f"Started: {module.key}"
            assert activity[2 * index + 1].startswith(f"{module.key} · {module.status.value}")
        assert activity[-1] == f"Run {record.status.value} · report saved"


async def test_activity_shows_latest_error_and_copies_only_sanitized_events(tmp_path: Path) -> None:
    from time import monotonic

    from textual.widgets import Input, Static

    from sarasec.findings.models import Coverage, ModuleResult, ModuleStatus
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunProgress, RunScreen

    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        screen = RunScreen(plan, loaded.manifest, PluginRegistry(), store)
        await app.push_screen(screen)
        await _until(pilot, lambda: screen.ready, "run setup")
        screen.running = True
        screen.run_started_at = monotonic()
        for index in range(200):
            screen._log_activity(f"Synthetic event {index}")
        for reason in (
            r'older error {"body":"{\"access_token\":\"synthetic_json_value\"}"}',
            "latest error Authorization: Token synthetic_header_value",
        ):
            result = ModuleResult(
                key="quality.ruff",
                mode="audit",
                status=ModuleStatus.ERROR,
                reason=reason,
                coverage=Coverage(analyzed=3, unit="files\x1b[31m"),
            )
            screen.on_run_progress(RunProgress(result.key, result))
        screen.action_toggle_activity()
        await pilot.press("slash")
        search = screen.query_one("#run-activity-filter", Input)
        await _until(pilot, lambda: search.has_focus, "activity filter focus")
        search.value = "no matches"
        activity = screen.query_one("#run-activity", Static)
        await _until(pilot, lambda: "0 matches" in str(activity.render()), "filtered activity")
        rendered = str(activity.render())
        assert "LAST ERROR" in rendered and "latest error Authorization: [REDACTED]" in rendered
        assert "older error" not in rendered and "synthetic_header_value" not in rendered

        await pilot.press("enter")
        await _until(pilot, lambda: "y" in app.active_bindings, "activity copy shortcut")
        await pilot.press("y")
        await _until(pilot, lambda: bool(app.clipboard), "copied activity")
        assert "2 earlier events omitted" in app.clipboard
        assert r'older error {"body":"{\"access_token\":[REDACTED]' in app.clipboard
        assert "latest error Authorization: [REDACTED]" in app.clipboard
        assert "analyzed 3 files" in app.clipboard and "\x1b" not in app.clipboard
        assert "synthetic_json_value" not in app.clipboard
        assert "synthetic_header_value" not in app.clipboard


def test_network_enabled_plan_is_refused_before_running(tmp_path: Path) -> None:
    from dataclasses import replace

    from sarasec.core.planner import PlanStatus

    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    network_entry = replace(plan.entries[0], network_active=True, status=PlanStatus.PLANNED)
    plan = replace(plan, entries=(network_entry,))
    store = Store(tmp_path / "state")
    with pytest.raises(ValueError, match="Network-enabled"):
        run_local_plan(plan, loaded.manifest, PluginRegistry(), store, tmp_path, threading.Event())
    assert not store.path.exists()


async def test_service_health_requires_a_destination_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yaml
    from textual.containers import VerticalScroll
    from textual.widgets import Button, Input, Static

    from sarasec.plugins.package import package_digest
    from sarasec.plugins.registry import load_registry, register_package
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.health import HealthConfirmationScreen
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    monkeypatch.setattr("sarasec.core.netgrant.in_pull_request_job", lambda: False)
    monkeypatch.setattr("sarasec.core.netgrant.ci_network_restriction", lambda: None)
    monkeypatch.setattr("sarasec.core.planner.egress_support", lambda: None)
    check = "org.sarasec.security/service_health"
    manifest = load_manifest(Path("examples/targets/demo/sarasec.yaml")).manifest
    body = manifest.model_dump(mode="json")
    body["target"]["environments"] = ["isolated_test"]
    body["execution"].update(network="allowed", default_profile="health")
    body["profiles"]["health"] = [check]
    host = "health." + ".".join(("a" * 60, "b" * 60, "c" * 60)) + ".test"
    body["network_tests"].update(
        allowed_environments=["isolated_test"],
        allowed_hosts=[f"{host}:8080"],
        max_requests=1,
    )
    body["plugin_checks"][check] = {
        "mode": "advisory",
        "settings": {"base_url": f"http://{host}:8080"},
    }
    path = tmp_path / "manifest.yaml"
    path.write_text(yaml.safe_dump(body), encoding="utf-8")
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    store.register_target(
        manifest.target.id, manifest.target.repository, loaded.path, loaded.digest
    )
    package = Path("src/sarasec/bundle/security").resolve()
    register_package(store, package, package_digest(package))
    registry = load_registry(store)
    plan = build_plan(loaded.manifest, loaded.digest, "health", Context.LOCAL, registry)
    with pytest.raises(ValueError, match="Confirm this service health request"):
        run_local_plan(plan, loaded.manifest, registry, store, tmp_path, threading.Event())
    with pytest.raises(ValueError, match="Confirm this service health request"):
        run_local_plan(
            plan,
            loaded.manifest,
            registry,
            store,
            tmp_path,
            threading.Event(),
            confirmed_health_plan="different-plan",
        )

    approved: list[str | None] = []

    def record_launch(
        self: RunScreen,
        repo: Path,
        baseline: RunRecord | None,
        source: str | None,
        head: str | None,
        base: str | None,
        confirmation: str | None,
    ) -> None:
        approved.append(confirmation)

    monkeypatch.setattr(RunScreen, "run_in_background", record_launch)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 10)) as pilot:
        await pilot.press("down", "enter")
        await _until(pilot, lambda: app.selected_target is not None, "selected health target")
        await pilot.press("r")
        screen = app.screen
        assert isinstance(screen, RunScreen)
        await _until(pilot, lambda: screen.ready, "service health run setup")
        screen.query_one("#run-repo", Input).value = str(tmp_path)
        await pilot.press("ctrl+enter")
        await _until(
            pilot,
            lambda: (
                isinstance(app.screen, HealthConfirmationScreen)
                and bool(app.screen.query("#health-details"))
            ),
            "destination confirmation",
        )
        confirmation = app.screen
        assert isinstance(confirmation, HealthConfirmationScreen)
        details = confirmation.query_one("#health-details", VerticalScroll)
        await _until(
            pilot,
            lambda: confirmation.focused is details and details.max_scroll_y > 0,
            "confirmation focus and layout",
        )
        assert confirmation.focused is details and details.scroll_y == 0
        assert details.max_scroll_y > 0
        displayed = str(confirmation.query_one("#health-scope", Static).render())
        assert displayed.startswith(f"GET http://{host}:8080/health")
        assert "isolated_test" in displayed and "1 requests" in displayed
        await pilot.press("pagedown")
        await _until(pilot, lambda: details.scroll_y > 0, "confirmation scrolling")
        assert not approved
        await pilot.press("escape")
        await _until(
            pilot, lambda: not screen.preparing and app.screen is screen, "dismissed confirmation"
        )
        assert not approved
        await pilot.press("ctrl+enter")
        await _until(
            pilot,
            lambda: (
                isinstance(app.screen, HealthConfirmationScreen)
                and bool(app.screen.query("#confirm-health"))
            ),
            "reopened destination confirmation",
        )
        confirm = app.screen.query_one("#confirm-health", Button)
        await _until(
            pilot,
            lambda: (
                confirm.is_on_screen
                and confirm.region.width > 0
                and confirm.region.height > 0
                and app.screen.region.contains_region(confirm.region)
            ),
            "confirmation button layout",
        )
        assert await pilot.click(confirm)
        await _until(pilot, lambda: approved == [plan.digest], "confirmed plan launch")


async def test_run_screen_shows_runner_failure_without_claiming_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from textual.widgets import Input, Static

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RunScreen

    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    repo = tmp_path / "checkout"
    repo.mkdir()

    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("synthetic store failure")

    monkeypatch.setattr("sarasec.tui.run.run_local_plan", fail)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter", "p", "r")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        for _ in range(50):
            if screen.ready:
                break
            await pilot.pause(0.1)
        assert screen.ready
        screen.query_one("#run-repo", Input).value = str(repo)
        await pilot.press("ctrl+enter")
        for _ in range(50):
            if screen.finished:
                break
            await pilot.pause(0.1)
        assert screen.finished and not screen.running
        status = str(screen.query_one("#run-status", Static).render())
        assert "Run failed: synthetic store failure" in status
        assert "stored as" not in status and "passed" not in status
        assert "f" not in app.active_bindings
        assert not store.list_runs()


async def _exercise_registered_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, force_refusal: bool
) -> None:
    import sys

    import yaml
    from textual.widgets import Input, Static

    from sarasec.core.executor import sandbox_available
    from sarasec.core.planner import PlanStatus
    from sarasec.findings.models import ModuleStatus
    from sarasec.plugins.package import package_digest
    from sarasec.plugins.registry import register_package
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.plan import PlanScreen
    from sarasec.tui.run import RunScreen

    if not force_refusal and not sandbox_available():
        pytest.skip("no supported sandbox on this host")
    key = "org.example.synthetic/scan"
    package = tmp_path / "plugin"
    package.mkdir()
    # A refusal must not execute even this synthetic script.
    script = (
        "import json, os\n"
        + ("open('unexpected-execution', 'w').write('ran')\n" if force_refusal else "")
        + "print(json.dumps({'protocol': 1, 'check': os.environ['SARASEC_CHECK_ID'], "
        "'findings': [], 'coverage': {'analyzed': 1}}))\n"
    )
    (package / "check.py").write_text(script, encoding="utf-8")
    descriptor = {
        "schema_version": 1,
        "plugin_id": "org.example.synthetic",
        "plugin_version": "1.0.0",
        "host_api": {"major": 1, "min_minor": 1},
        "title": "Synthetic",
        "publisher": "Example",
        "documentation": "https://example.org",
        "license": "MIT",
        "checks": [
            {
                "id": "scan",
                "title": "Scan",
                "category": "quality",
                "kind": "deterministic",
                "contexts": ["local"],
                "modes": ["off", "audit"],
                "default_mode": "audit",
                "entrypoint": {"script": "check.py"},
            }
        ],
    }
    (package / "sarasec-plugin.yaml").write_text(yaml.safe_dump(descriptor), encoding="utf-8")
    store = Store(tmp_path / "state")
    register_package(store, package, package_digest(package))
    source = yaml.safe_load(Path("examples/targets/demo/sarasec.yaml").read_text(encoding="utf-8"))
    source["profiles"] = {"standard": [key]}
    source["checks"] = {}
    path = tmp_path / "manifest.yaml"
    path.write_text(yaml.safe_dump(source), encoding="utf-8")
    loaded = load_manifest(path)
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    repo = tmp_path / "checkout"
    repo.mkdir()
    if force_refusal:
        # On Windows python3 may not exist; reach the confinement check without launching it.
        monkeypatch.setattr("sarasec.core.executor.resolve_binary", lambda *args: sys.executable)
        monkeypatch.setattr("sarasec.core.executor.sandbox_available", lambda: False)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "p")
        assert isinstance(app.screen, PlanScreen)
        plan = app.screen.plan
        assert plan.entries[0].key == key and plan.entries[0].status is PlanStatus.PLANNED
        await pilot.press("r")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        for _ in range(50):
            if screen.ready:
                break
            await pilot.pause(0.1)
        assert screen.ready
        screen.query_one("#run-repo", Input).value = str(repo)
        await pilot.press("ctrl+enter")
        for _ in range(100):
            if screen.finished:
                break
            await pilot.pause(0.1)
        assert screen.finished
        rows = store.list_runs()
        assert len(rows) == 1
        record = store.get_run(rows[0][0])
        assert record is not None and record.plan_digest == plan.digest
        assert len(record.modules) == 1 and record.modules[0].key == key
        result_text = render_text(screen.query_one("#run-result", Static).content)
        assert key in result_text
        assert record.modules[0].plugin is not None
        if force_refusal:
            assert record.status is RunStatus.INCOMPLETE
            assert record.modules[0].status is ModuleStatus.ERROR
            assert "cannot confine" in (record.modules[0].reason or "")
            assert "cannot confine" in result_text
            assert not (repo / "unexpected-execution").exists()
        else:
            assert record.status is RunStatus.PASSED
            assert record.modules[0].status is ModuleStatus.PASSED
            assert record.verdict is not None and record.verdict.status is RunStatus.PASSED
            assert "passed" in result_text


async def test_registered_plugin_is_refused_without_sandbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _exercise_registered_plugin(tmp_path, monkeypatch, force_refusal=True)


async def test_registered_plugin_runs_in_real_sandbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _exercise_registered_plugin(tmp_path, monkeypatch, force_refusal=False)


def _demo_app(tmp_path: Path):  # type: ignore[no-untyped-def]
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource

    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    return WorkbenchApp(RegistryTargetSource(store))


async def _until(pilot, condition, what: str) -> None:  # type: ignore[no-untyped-def]
    for _ in range(100):
        if condition():
            return
        await pilot.pause(0.05)
    raise AssertionError(f"timed out waiting for {what}")


async def _select_demo_target(pilot, app) -> None:  # type: ignore[no-untyped-def]
    await _until(
        pilot,
        lambda: bool(app.query("#targets ListItem")) and app.query_one("#targets").has_focus,
        "the target list to be ready",
    )
    await pilot.press("down", "enter")
    await _until(pilot, lambda: app.selected_target is not None, "selection to be set")


async def test_leaving_the_run_screen_before_it_has_mounted_is_safe(tmp_path: Path) -> None:
    """Esc can arrive while the screen's widgets are still mounting (slow CI runners).

    Removing a screen mid-mount used to fail inside Textual's Select with a missing overlay.
    """
    from sarasec.tui.run import RunScreen

    app = _demo_app(tmp_path)
    async with app.run_test(size=(100, 24)) as pilot:
        await _select_demo_target(pilot, app)
        for _ in range(5):
            app.action_run()  # pushes the screen without waiting for it to mount
            screen = app.screen
            assert isinstance(screen, RunScreen) and not screen.is_mounted
            screen.action_back()
            await _until(
                pilot, lambda: not isinstance(app.screen, RunScreen), "the screen to close"
            )
        assert not isinstance(app.screen, RunScreen)


async def test_leaving_twice_before_the_run_screen_has_mounted_pops_it_once(
    tmp_path: Path,
) -> None:
    from sarasec.tui.run import RunScreen

    app = _demo_app(tmp_path)
    async with app.run_test(size=(100, 24)) as pilot:
        await _select_demo_target(pilot, app)
        main = app.screen
        app.action_run()
        screen = app.screen
        assert isinstance(screen, RunScreen) and not screen.is_mounted
        screen.action_back()
        screen.action_back()
        await _until(pilot, lambda: not isinstance(app.screen, RunScreen), "the screen to close")
        await pilot.pause()
        assert app.screen is main


async def test_a_baseline_read_that_finishes_after_the_screen_closed_is_harmless(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sarasec.tui.run import RunScreen

    started, release, finished = threading.Event(), threading.Event(), threading.Event()
    original = RunScreen._read_baselines

    def slow(screen: RunScreen) -> tuple[list[tuple[str, str]], dict[str, RunRecord], str]:
        started.set()
        try:
            assert release.wait(10), "test did not release the baseline read"
            return original(screen)
        finally:
            finished.set()

    monkeypatch.setattr(RunScreen, "_read_baselines", slow)
    app = _demo_app(tmp_path)
    async with app.run_test(size=(100, 24)) as pilot:
        await _select_demo_target(pilot, app)
        app.action_run()
        screen = app.screen
        assert isinstance(screen, RunScreen)
        try:
            await _until(pilot, started.is_set, "the baseline read to start")
            await pilot.press("escape")
            await _until(pilot, lambda: not screen.is_attached, "the screen to detach")
            assert not finished.is_set()
        finally:
            release.set()
            if started.is_set():
                await _until(pilot, finished.is_set, "the baseline read to finish")
        await pilot.pause()
        assert not screen.ready


async def test_the_run_screen_tolerates_its_form_being_torn_down(tmp_path: Path) -> None:
    """Between a screen starting to close and being detached its widgets can already be gone."""
    from textual.widgets import Select

    from sarasec.tui.run import RunScreen

    app = _demo_app(tmp_path)
    async with app.run_test(size=(100, 24)) as pilot:
        await _select_demo_target(pilot, app)
        await pilot.press("r")
        screen = app.screen
        assert isinstance(screen, RunScreen)
        await _until(pilot, lambda: screen.ready, "the run screen to finish loading")
        await screen.query_one("#run-baseline", Select).remove()
        assert screen.check_action("back", ()) is True  # bindings are re-checked while closing
        await screen._load_initial_values()  # a late loader must not raise
        assert screen.is_attached


def test_single_check_retry_marks_omitted_checks_incomplete() -> None:
    from dataclasses import replace

    from sarasec.core.planner import PlanStatus
    from sarasec.tui.run import _retry_plan

    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    planned = [entry for entry in plan.entries if entry.status is PlanStatus.PLANNED]
    selected, other = planned[:2]
    scoped = _retry_plan(plan, selected.key)
    scoped_keys = [entry.key for entry in scoped.entries if entry.status is PlanStatus.PLANNED]
    assert scoped_keys == [selected.key]
    assert next(entry for entry in scoped.entries if entry.key == other.key).status is (
        PlanStatus.NOT_CONFIGURED
    )
    assert scoped.digest != plan.digest
    assert (scoped.profile, scoped.context, scoped.manifest_digest) == (
        plan.profile,
        plan.context,
        plan.manifest_digest,
    )
    network = replace(plan, entries=(replace(selected, network_active=True), other))
    with pytest.raises(ValueError, match="offline"):
        _retry_plan(network, selected.key)
    with pytest.raises(ValueError, match="local"):
        _retry_plan(replace(plan, context=Context.PULL_REQUEST), selected.key)


async def test_retry_opens_setup_and_persists_a_separate_partial_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from textual.widgets import Input, Static

    from sarasec.core.adapter import AdapterContext, AdapterResult
    from sarasec.core.planner import PlanStatus
    from sarasec.findings.models import Coverage
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.run import RetryCheckScreen, RunScreen

    class FixtureAdapter:
        capability_version = "1"
        advisory = False

        def __init__(self, key: str) -> None:
            self.key = key

        def run(self, ctx: AdapterContext) -> AdapterResult:
            executed.append(ctx.entry.key)
            if executed.count(ctx.entry.key) == 1:
                return AdapterResult(errors=("Synthetic scanner failure",))
            return AdapterResult(coverage=Coverage(analyzed=1))

    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    executed: list[str] = []
    monkeypatch.setattr(
        "sarasec.tui.run.default_adapters",
        lambda: {key: FixtureAdapter(key) for key in ("quality.ruff", "quality.mypy")},
    )
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    store = Store(tmp_path / "state")
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 12)) as pilot:
        screen = RunScreen(plan, loaded.manifest, PluginRegistry(), store)
        await app.push_screen(screen)
        await _until(pilot, lambda: screen.ready, "run setup")
        assert "t" not in screen.active_bindings
        screen.query_one("#run-repo", Input).value = str(checkout)
        await pilot.press("ctrl+enter")
        await _until(pilot, lambda: screen.record is not None, "original failed report")
        original = screen.record
        assert original is not None and original.context == "local"
        assert original.module_status["quality.ruff"] == "error"
        assert original.module_status["quality.mypy"] == "error"

        await pilot.press("t")
        await _until(pilot, lambda: isinstance(app.screen, RetryCheckScreen), "retry chooser")
        chooser = app.screen
        assert isinstance(chooser, RetryCheckScreen)
        assert chooser.keys == ("quality.ruff", "quality.mypy")
        await pilot.press("escape")
        await _until(pilot, lambda: app.screen is screen, "return to completed run")
        assert executed == ["quality.ruff", "quality.mypy"]

        await pilot.press("t")
        await _until(pilot, lambda: isinstance(app.screen, RetryCheckScreen), "reopened chooser")
        await pilot.press("down", "enter")
        await _until(
            pilot,
            lambda: isinstance(app.screen, RunScreen) and app.screen is not screen,
            "scoped setup",
        )
        scoped = app.screen
        assert isinstance(scoped, RunScreen)
        await _until(pilot, lambda: scoped.ready, "scoped checkout")
        assert "Other planned checks remain incomplete" in str(
            scoped.query_one("#run-retry-scope", Static).content
        )
        assert scoped.query_one("#run-repo", Input).value == str(checkout)
        assert executed == ["quality.ruff", "quality.mypy"]
        planned = [entry.key for entry in scoped.plan.entries if entry.status is PlanStatus.PLANNED]
        assert planned == ["quality.mypy"]

        await pilot.press("ctrl+enter")
        await _until(pilot, lambda: scoped.record is not None, "saved scoped report")
        result = scoped.record
        assert result is not None
        assert result.status is RunStatus.INCOMPLETE
        assert result.module_status["quality.ruff"] == "incomplete"
        assert result.module_status["quality.mypy"] == "passed"
        assert store.get_run(result.run_id) == result
        assert store.get_run(original.run_id) == original
    assert executed == ["quality.ruff", "quality.mypy", "quality.mypy"]


def test_retry_refuses_a_plugin_removed_after_the_original_plan(tmp_path: Path) -> None:
    from sarasec.plugins.package import package_digest
    from sarasec.plugins.registry import load_registry, register_package, unregister
    from sarasec.tui.run import _retry_plan, _retry_registry

    store = Store(tmp_path / "state")
    package = Path("src/sarasec/bundle/quality").resolve()
    register_package(store, package, package_digest(package))
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    registry = load_registry(store)
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL, registry)
    scoped = _retry_plan(plan, "quality.ruff")
    registered = _retry_registry(scoped, "quality.ruff", store).check("quality.ruff")
    assert registered is not None
    assert unregister(store, registered.plugin.plugin_id)
    assert package.is_dir()
    with pytest.raises(ValueError, match="registration changed"):
        _retry_registry(scoped, "quality.ruff", store)
