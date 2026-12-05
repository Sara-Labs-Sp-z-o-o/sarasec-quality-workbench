"""Exercise the read-only plan preview with synthetic targets."""

import asyncio
from io import StringIO
from pathlib import Path

import pytest
import yaml
from rich.console import Console
from rich.table import Table
from textual.containers import VerticalScroll
from textual.widgets import ListView, OptionList, Select, Static
from tui_render_support import render_text

from sarasec.bundle import BUNDLE_DIR
from sarasec.config.loader import load_manifest
from sarasec.config.schema import Manifest
from sarasec.core.module_config import ModuleConfiguration
from sarasec.core.planner import Context, PlanStatus, build_plan
from sarasec.core.store import Store
from sarasec.plugins.package import package_digest
from sarasec.plugins.registry import register_package
from sarasec.tui.app import WorkbenchApp
from sarasec.tui.footer import ShortcutFooter, ShortcutKey
from sarasec.tui.models import RegistryTargetSource
from sarasec.tui.plan import (
    PlanConfigurationScreen,
    PlanContextScreen,
    PlanScreen,
    _render_override,
    render_plan,
)


def registered_target(tmp_path: Path) -> tuple[Store, Path]:
    path = tmp_path / "sarasec.yaml"
    data = yaml.safe_load(Path("examples/targets/demo/sarasec.yaml").read_text(encoding="utf-8"))
    data["checks"]["security"]["dast"]["mode"] = "audit"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    return store, path


def test_plan_preview_shows_real_planner_restrictions(tmp_path: Path) -> None:
    _, path = registered_target(tmp_path)
    loaded = load_manifest(path)
    plan = build_plan(loaded.manifest, loaded.digest, "deep", Context.LOCAL)
    dast = next(e for e in plan.entries if e.key == "security.dast")
    assert dast.status is PlanStatus.BLOCKED_NETWORK
    output = StringIO()
    Console(file=output, width=120, color_system=None).print(
        render_plan(plan, loaded.manifest, {"quality.complexity"})
    )
    text = output.getvalue()
    assert "PLAN PREVIEW" in text
    assert "Read-only · no checks will run" in text
    assert text.index("OVERVIEW") < text.index("NETWORK") < text.index("CHECKS")
    assert text.index("INTEGRATIONS") < text.index("PLAN DETAILS")
    assert "including saved local revisions" in text
    assert "network-active" in text
    assert "execution.network" in text
    assert "denied" in text
    assert "not evaluated" in text
    standard = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    standard_output = StringIO()
    Console(file=standard_output, width=120, color_system=None).print(
        render_plan(standard, loaded.manifest, {"quality.ruff"})
    )
    assert "unavailable" in standard_output.getvalue()
    assert "available" in standard_output.getvalue()
    assert "Allowlisted hosts: none" in text
    assert plan.digest in text

    narrow_output = StringIO()
    Console(file=narrow_output, width=60, color_system=None).print(
        render_plan(plan, loaded.manifest, {"quality.complexity"}, compact=True)
    )
    narrow_text = narrow_output.getvalue()
    assert "quality.complexity" in narrow_text
    assert "blocked_network" in narrow_text
    assert "not evaluated" in narrow_text
    assert plan.digest in "".join(narrow_text.split())


async def test_plan_uses_selected_profile_and_leaves_files_unchanged(tmp_path: Path) -> None:
    store, path = registered_target(tmp_path)
    before = path.read_bytes()
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 10)) as pilot:
        await pilot.press("down", "enter")
        app.query_one("#profile", Select).value = "deep"
        await pilot.press("p")
        assert isinstance(app.screen, PlanScreen)
        loaded = load_manifest(path)
        assert app.screen.plan == build_plan(loaded.manifest, loaded.digest, "deep", Context.LOCAL)
        table = next(item for item in app.screen.preview.renderables if isinstance(item, Table))
        assert len(table.columns) == 2
        scroll = app.screen.query_one("#plan-content", VerticalScroll)
        await pilot.press("end")
        for _ in range(30):
            if scroll.scroll_y == scroll.max_scroll_y:
                break
            await pilot.pause(0.1)
        assert scroll.max_scroll_y > 0
        assert scroll.scroll_y == scroll.max_scroll_y
        assert "checkout" in app.export_screenshot()
        await pilot.resize_terminal(120, 24)
        await pilot.pause()
        table = next(item for item in app.screen.preview.renderables if isinstance(item, Table))
        assert len(table.columns) == 4
        await pilot.press("escape")
        assert not isinstance(app.screen, PlanScreen)
    assert path.read_bytes() == before


async def test_plan_without_valid_selection_is_refused(tmp_path: Path) -> None:
    app = WorkbenchApp(RegistryTargetSource(Store(tmp_path / "state")))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("p")
        assert not isinstance(app.screen, PlanScreen)
        assert "Select a valid target" in str(app.query_one("#selection", Static).render())


async def test_plan_refuses_stale_profile(tmp_path: Path) -> None:
    store, path = registered_target(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        targets = app.query_one("#targets", ListView)
        async with asyncio.timeout(10):
            while not targets.children or not targets.has_focus:
                await pilot.pause(0.02)
        await pilot.press("down", "enter")
        async with asyncio.timeout(10):
            while app.selected_target is None:
                await pilot.pause(0.02)
        profile = app.query_one("#profile", Select)
        profile.value = "pre-commit"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        del data["profiles"]["pre-commit"]
        path.write_text(yaml.safe_dump(data), encoding="utf-8")
        await pilot.press("p")
        assert not isinstance(app.screen, PlanScreen)
        selection = app.query_one("#selection", Static)
        assert "Profile no longer available. Press F5 on Targets." in str(selection.content)
        await pilot.press("f5")
        await app.workers.wait_for_complete()
        await pilot.press("enter")
        async with asyncio.timeout(10):
            while app.selected_target is None or profile.value != "standard":
                await pilot.pause(0.02)
        await pilot.press("p")
        plan = app.screen
        assert isinstance(plan, PlanScreen)
        async with asyncio.timeout(10):
            while not plan.is_mounted or app.focused is None or app.focused.id != "plan-content":
                await pilot.pause(0.02)
        assert plan.plan.profile == "standard"
        await pilot.press("escape")
        async with asyncio.timeout(10):
            while plan.is_attached:
                await pilot.pause(0.02)
    assert not store.list_runs(target_id="demo-app")


async def test_plan_refuses_manifest_that_becomes_invalid(tmp_path: Path) -> None:
    store, path = registered_target(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter")
        path.write_text("not: [valid yaml", encoding="utf-8")
        await pilot.press("p")
        assert not isinstance(app.screen, PlanScreen)
        assert "Cannot open plan:" in str(app.query_one("#selection", Static).render())


@pytest.mark.parametrize(
    ("context", "offset"),
    [(Context.PULL_REQUEST, 1), (Context.SCHEDULED, 2), (Context.MANUAL, 3)],
)
async def test_context_preview_uses_repository_configuration_and_cannot_launch(
    tmp_path: Path, context: Context, offset: int
) -> None:
    store, path = registered_target(tmp_path)
    config = ModuleConfiguration(store, "demo-app")
    state = config.load()
    changes = state.effective.manifest.model_dump(mode="json")
    changes["checks"]["security"]["secrets"]["mode"] = "off"
    config.save(state, Manifest.model_validate(changes))
    original = path.read_bytes()
    app = WorkbenchApp(RegistryTargetSource(store))

    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("down", "enter", "p")
        screen = app.screen
        assert isinstance(screen, PlanScreen)
        assert screen.manifest.checks["security"]["secrets"].mode == "off"

        def showing(context: Context) -> bool:
            return screen.plan.context is context and not screen.loading_context

        await pilot.press("c")
        async with asyncio.timeout(5):
            while not (
                isinstance(app.screen, PlanContextScreen) and isinstance(app.focused, OptionList)
            ):
                await pilot.pause(0.02)
        await pilot.press(*(("down",) * offset + ("enter",)))
        async with asyncio.timeout(5):
            while not showing(context):
                await pilot.pause(0.02)

        assert screen.manifest == state.base.manifest
        assert screen.manifest.checks["security"]["secrets"].mode == "audit"
        assert not screen.check_action("launch", ())
        assert "r" not in screen.active_bindings
        await pilot.press("r")
        assert screen.is_active

        await pilot.press("d")
        configuration = app.screen_stack[-1]
        assert isinstance(configuration, PlanConfigurationScreen)
        assert configuration.plan is screen.plan and configuration.manifest == state.base.manifest
        await pilot.press("escape")
        assert screen.is_active

        await pilot.press("c")
        async with asyncio.timeout(5):
            while not (
                isinstance(app.screen, PlanContextScreen) and isinstance(app.focused, OptionList)
            ):
                await pilot.pause(0.02)
        await pilot.press(*(("up",) * offset + ("enter",)))
        async with asyncio.timeout(5):
            while not showing(Context.LOCAL):
                await pilot.pause(0.02)
        assert screen.manifest.checks["security"]["secrets"].mode == "off"
        assert screen.check_action("launch", ())
    assert path.read_bytes() == original
    assert not store.list_runs(target_id="demo-app")


async def test_repository_preview_survives_an_unusable_local_revision(tmp_path: Path) -> None:
    store, path = registered_target(tmp_path)
    registered = store.get_target("demo-app")
    assert registered is not None
    original = path.read_bytes()
    store.append_module_revision(registered, load_manifest(path).digest, None, '{"target": {}}')
    app = WorkbenchApp(RegistryTargetSource(store))

    async with app.run_test(size=(36, 12)) as pilot:
        await pilot.press("down", "enter", "p")
        screen = app.screen
        assert isinstance(screen, PlanScreen)
        assert screen.plan.context is Context.PULL_REQUEST
        assert not screen.check_action("launch", ())
        assert "r" not in screen.active_bindings
        status = screen.query_one("#plan-context-status", Static)
        assert "Local plan unavailable" in str(status.content)
        detail = screen.query_one("#plan-context-error", Static)
        assert detail.display
        assert "Open Modules to restore a local revision" in str(detail.content)

        footer = screen.query_one(ShortcutFooter)
        async with asyncio.timeout(5):
            while True:
                shortcuts = list(footer.query(ShortcutKey))
                if len(shortcuts) >= 5 and all(key.region.area for key in shortcuts):
                    break
                await pilot.pause(0.02)
        for key in shortcuts:
            assert footer.region.contains_region(key.region)
        await pilot.press("end", "c")
        async with asyncio.timeout(5):
            while not (
                isinstance(app.screen, PlanContextScreen) and isinstance(app.focused, OptionList)
            ):
                await pilot.pause(0.02)
        await pilot.press("up", "enter")
        async with asyncio.timeout(5):
            while not status.region.area or "Cannot preview local" not in str(status.content):
                await pilot.pause(0.02)
        assert status.display and detail.display
        assert "Open Modules to restore a local revision" in str(detail.content)
        assert screen.plan.context is Context.PULL_REQUEST
        await pilot.press("r")
        assert screen.is_active
    assert path.read_bytes() == original
    assert not store.list_runs(target_id="demo-app")


@pytest.mark.parametrize("disabled", [False, True])
async def test_plan_configuration_inspects_inputs_without_running(
    tmp_path: Path, disabled: bool
) -> None:
    store, path = registered_target(tmp_path)
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    artifact = f"reports/{'a' * 160}/{'b' * 150}/coverage.json"
    payload["target"]["artifacts"] = {"coverage": artifact}
    payload["profiles"]["standard"] = [
        "quality.coverage",
        "security.sast",
        "security.dast",
        "example.plugin/check",
    ]
    if disabled:
        payload["checks"]["quality"]["coverage"]["mode"] = "off"
    payload["plugin_checks"] = {
        "org.sarasec.quality/coverage": {"mode": "audit", "settings": {"min_line_percent": 85}},
        "example.plugin/check": {
            "mode": "audit",
            "settings": {"credentials": ["synthetic-private-a", "synthetic-private-b"]},
        },
    }
    path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    original = path.read_bytes()
    package = BUNDLE_DIR / "quality"
    register_package(store, package, package_digest(package))
    app = WorkbenchApp(RegistryTargetSource(store))

    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("down", "enter", "p")
        plan_screen = app.screen
        assert isinstance(plan_screen, PlanScreen)
        await pilot.press("d")
        screen = app.screen_stack[-1]
        assert isinstance(screen, PlanConfigurationScreen)
        output = screen.query_one("#plan-configuration-report", Static)
        wide = render_text(output.content, width=128)
        headings = next(line for line in wide.splitlines() if "Mode (source)" in line)
        assert headings.split() == ["Check", "Mode", "(source)", "Planner", "Configuration"]
        assert "low severity" in wide and "medium confidence" in wide
        assert artifact in "".join(wide.split()) and "Languages: python" in wide
        assert "Gate threshold:" in wide and "Source: ci_artifacts" not in wide
        assert ("Plugin version:" in wide) is not disabled
        assert ("min_line_percent = 85" in wide) is not disabled
        assert "Override values unavailable" in wide and "synthetic-private" not in wide
        if disabled:
            assert wide.count("Override values unavailable") == 2

        breakpoint_wide = render_text(output.content, width=106)
        breakpoint_compact = render_text(output.content, width=105)
        assert "Mode (source)" in breakpoint_wide and "blocked_network" in breakpoint_wide
        assert "Planner: blocked_network" in breakpoint_compact

        viewport = screen.query_one(VerticalScroll)
        async with asyncio.timeout(5):
            while not viewport.has_focus:
                await pilot.pause(0.02)
        await pilot.resize_terminal(36, 12)
        narrow = render_text(output.content, width=36)
        assert "Check configuration" in narrow
        assert "Mode: gate (manifest)" in narrow and "Planner: planned" in narrow
        assert ("min_line_percent = 85" in narrow) is not disabled
        await pilot.press("end")
        async with asyncio.timeout(5):
            while not viewport.scroll_y:
                await pilot.pause(0.02)

        await pilot.press("r")
        assert screen.is_active
        await pilot.press("escape")
        assert plan_screen.is_active
    assert path.read_bytes() == original
    assert not store.list_runs(target_id="demo-app")


def test_override_redaction_hides_an_entire_sensitive_list() -> None:
    assert _render_override("api_tokens", ["first", "second"]) == "api_tokens = [REDACTED]"
    sensitive_name = f"github_pat_{'a' * 24}_tokens"
    assert _render_override(sensitive_name, ["first", "second"]) == "[REDACTED] = [REDACTED]"
    assert _render_override("min_line_percent", 85) == "min_line_percent = 85"
    values = ["reports/a.json", 'credentials: ["first", "second"]', "reports/b.json"]
    assert _render_override("reports", values) == (
        'reports = ["reports/a.json", "[REDACTED]", "reports/b.json"]'
    )
