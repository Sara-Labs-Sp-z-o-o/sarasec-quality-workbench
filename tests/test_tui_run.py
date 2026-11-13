"""Run launcher delegates to the shared runner and persists truthful results."""

import threading
from pathlib import Path

import pytest

from sarasec.config.loader import load_manifest
from sarasec.core.planner import Context, build_plan
from sarasec.core.store import Store
from sarasec.findings.models import RunStatus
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
    stored = store.get_run(record.run_id)
    assert stored is not None and stored.report_digest == record.report_digest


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
    from textual.widgets import Input, Static

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.plan import PlanScreen
    from sarasec.tui.run import RunScreen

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
        await pilot.press("q")
        assert screen.query_one("#run-repo", Input).value == "q"
        screen.query_one("#run-repo", Input).value = ""
        await pilot.press("enter")
        assert "Enter a checkout" in str(screen.query_one("#run-status", Static).render())
        assert not store.list_runs()
        screen.query_one("#run-repo", Input).value = str(repo)
        await pilot.press("enter")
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
        assert "Policy not evaluated" in str(screen.query_one("#run-status", Static).render())
        assert len(store.list_runs()) == 1
        assert "f" in app.active_bindings
        await pilot.press("f")
        from sarasec.tui.findings import ResultsScreen

        assert isinstance(app.screen, ResultsScreen)
        await pilot.press("escape", "escape")
        assert isinstance(app.screen, PlanScreen)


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
        plan: object,
        manifest: object,
        registry: object,
        store: object,
        repo: object,
        cancel: threading.Event,
    ) -> object:
        started.set()
        assert cancel.wait(5)
        return real_run(plan, manifest, registry, store, repo, cancel)  # type: ignore[arg-type]

    monkeypatch.setattr("sarasec.tui.run.run_local_plan", wait_for_cancel)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter", "p", "r")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        screen.query_one(Input).value = str(repo)
        await pilot.press("enter")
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

    def fail(*args: object) -> None:
        raise RuntimeError("synthetic store failure")

    monkeypatch.setattr("sarasec.tui.run.run_local_plan", fail)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter", "p", "r")
        assert isinstance(app.screen, RunScreen)
        screen = app.screen
        screen.query_one(Input).value = str(repo)
        await pilot.press("enter")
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
        screen.query_one(Input).value = str(repo)
        await pilot.press("enter")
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
            assert "passed" in result_text


async def test_registered_plugin_is_refused_without_sandbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _exercise_registered_plugin(tmp_path, monkeypatch, force_refusal=True)


async def test_registered_plugin_runs_in_real_sandbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _exercise_registered_plugin(tmp_path, monkeypatch, force_refusal=False)
