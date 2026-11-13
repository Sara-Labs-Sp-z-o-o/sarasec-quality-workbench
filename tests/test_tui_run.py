"""Run launcher delegates to the shared runner and persists truthful results."""

import threading
from pathlib import Path

import pytest

from sarasec.baseline.load import BaselineError
from sarasec.config.loader import load_manifest
from sarasec.config.schema import Manifest
from sarasec.core.planner import Context, Plan, build_plan
from sarasec.core.store import Store
from sarasec.findings.models import RunRecord, RunStatus
from sarasec.plugins.registry import PluginRegistry
from sarasec.tui.run import run_local_plan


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


def test_local_run_uses_verified_matching_stored_baseline(tmp_path: Path) -> None:
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    registry = PluginRegistry()
    baseline = run_local_plan(
        plan,
        loaded.manifest,
        registry,
        store,
        tmp_path,
        threading.Event(),
        head_sha="base-revision",
    )

    record = run_local_plan(
        plan,
        loaded.manifest,
        registry,
        store,
        tmp_path,
        threading.Event(),
        baseline=baseline,
        baseline_source=f"run {baseline.run_id}",
        base_sha="base-revision",
        head_sha="head-revision",
    )

    assert record.verdict is not None
    assert record.verdict.baseline.state == "used"
    assert record.verdict.baseline.source == f"run {baseline.run_id}"
    assert record.verdict.baseline.base_sha == "base-revision"
    assert store.get_run(record.run_id) == record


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
        await pilot.press("ctrl+enter")
        for _ in range(50):
            if screen.finished:
                break
            await pilot.pause(0.1)
        assert screen.finished and not screen.running
        assert "incomplete" in str(screen.query_one("#run-status", Static).render())
        details = str(screen.query_one("#run-result", Static).render())
        assert "quality.ruff: incomplete" in details
        assert "no adapter installed" in details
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
    baseline = run_local_plan(
        plan,
        loaded.manifest,
        PluginRegistry(),
        store,
        tmp_path,
        threading.Event(),
        head_sha="base-revision",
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
        assert screen.query_one("#run-base", Input).value == "base-revision"
        assert "Declared base matches" in str(
            screen.query_one("#run-baseline-info", Static).render()
        )
        screen.query_one("#run-repo", Input).value = str(tmp_path)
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


async def test_running_screen_requests_cancellation_and_waits_for_cleanup(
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
    ) -> RunRecord:
        started.set()
        assert cancel.wait(5)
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
        screen.query_one(Input).value = str(repo)
        await pilot.press("ctrl+enter")
        for _ in range(30):
            if started.is_set():
                break
            await pilot.pause(0.1)
        assert started.is_set() and screen.running
        assert "f" not in app.active_bindings
        await pilot.press("escape", "q")
        assert app.screen is screen and app.is_running
        assert "active" in str(screen.query_one("#run-status", Static).render())
        await pilot.press("ctrl+x")
        for _ in range(50):
            if screen.finished:
                break
            await pilot.pause(0.1)
        assert screen.finished and screen.cancel_event.is_set()
        assert "cancelled" in str(screen.query_one("#run-status", Static).render())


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
        screen.query_one(Input).value = str(repo)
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
        screen.query_one(Input).value = str(repo)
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
        result_text = str(screen.query_one("#run-result", Static).render())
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
