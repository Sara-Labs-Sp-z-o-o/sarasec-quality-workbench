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
        await pilot.pause()
        assert "incomplete" in app.export_screenshot()
        assert len(store.list_runs()) == 1
        await pilot.press("escape")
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
