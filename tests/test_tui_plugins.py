"""Plugin-backed module drafts use the shared registry and validation."""

import asyncio
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from sarasec.config.loader import LoadedManifest, load_manifest, manifest_digest
from sarasec.core.module_config import ModuleConfiguration, ModuleConfigurationState
from sarasec.core.store import Store
from sarasec.plugins.config import CheckConfigError
from sarasec.plugins.descriptor import CheckMode
from sarasec.plugins.package import package_digest
from sarasec.plugins.registry import PluginRegistry, load_registry, register_package
from sarasec.tui.modules import ModuleDraft


def test_plugin_draft_uses_descriptor_modes_and_validation(tmp_path: Path) -> None:
    package = Path("src/sarasec/bundle/quality").resolve()
    store = Store(tmp_path / "state")
    register_package(store, package, package_digest(package))
    registry = load_registry(store)
    manifest = load_manifest(Path("examples/targets/demo/sarasec.yaml")).manifest
    draft = ModuleDraft(manifest, registry)
    key = "org.sarasec.quality/coverage"
    assert draft.mode(key) == ("audit", "default")
    alias_mode = draft.mode("quality.coverage")[0]
    draft.set_plugin_settings(key, {"min_line_percent": 80})
    assert draft.mode("quality.coverage")[0] == alias_mode
    draft.reset()
    draft.cycle(key)
    assert draft.mode(key) == ("gate", "draft")
    draft.set_plugin_settings(key, {"min_line_percent": 80})
    draft.validate()
    assert draft.manifest().plugin_checks[key].settings["min_line_percent"] == 80
    with pytest.raises(CheckConfigError):
        draft.set_plugin_settings(key, {"min_line_percent": 101})
    assert draft.manifest().plugin_checks[key].settings["min_line_percent"] == 80
    draft.reset()
    assert draft.diff() == ""


async def test_modules_filter_by_registered_check_title(tmp_path: Path) -> None:
    from textual.widgets import Input

    from sarasec.bundle import BUNDLE_DIR
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.modules import ModulesScreen

    package = BUNDLE_DIR / "quality"
    store = Store(tmp_path / "state")
    register_package(store, package, package_digest(package))
    registry = load_registry(store)
    manifest = load_manifest(Path("examples/targets/demo/sarasec.yaml")).manifest
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 14)) as pilot:
        screen = ModulesScreen(manifest, registry)
        await app.push_screen(screen)
        await pilot.press("slash")
        query = screen.query_one("#module-filter", Input)
        async with asyncio.timeout(5):
            while not query.has_focus:
                await pilot.pause(0.02)
        await pilot.press(
            *("space" if char == " " else char for char in "line coverage regression")
        )
        async with asyncio.timeout(5):
            while screen.visible_keys != ["org.sarasec.quality/coverage_regression"]:
                await pilot.pause(0.02)

        # A title search still returns the normal row for an aliased check.
        check = registry.check("quality.ruff")
        assert check is not None
        query.value = check.check.title.upper()
        async with asyncio.timeout(5):
            while screen.visible_keys != ["quality.ruff"]:
                await pilot.pause(0.02)


@pytest.mark.parametrize("selected", [False, True])
def test_editing_an_inherited_plugin_gate_is_not_a_promotion(
    tmp_path: Path, selected: bool
) -> None:
    package = Path("src/sarasec/bundle/quality").resolve()
    store = Store(tmp_path / "state")
    register_package(store, package, package_digest(package))
    original = load_registry(store).plugins[0]
    descriptor = original.descriptor
    assert descriptor is not None
    checks = tuple(
        check.model_copy(update={"default_mode": CheckMode.GATE})
        if check.id == "coverage"
        else check
        for check in descriptor.checks
    )
    registry = PluginRegistry(
        (replace(original, descriptor=descriptor.model_copy(update={"checks": checks})),)
    )
    key = "org.sarasec.quality/coverage"
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    if selected:
        manifest = loaded.manifest.model_copy(update={"profiles": {"custom": (key,)}})
        loaded = LoadedManifest(manifest, loaded.path, manifest_digest(manifest))
    state = ModuleConfigurationState(loaded, loaded, [])
    draft = ModuleDraft(loaded.manifest, registry)
    draft.set_plugin_settings(key, {"min_line_percent": 80})
    config = ModuleConfiguration(store, loaded.manifest.target.id, registry)
    assert config.gate_changes(state, draft.manifest()) == ()


async def test_typed_plugin_fields_validate_and_preserve_inherited_defaults(tmp_path: Path) -> None:
    from textual.widgets import Button, Checkbox, DataTable, Input, Static

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.modules import ModulesScreen, PluginSettingsScreen
    from sarasec.tui.plugin_fields import PluginFieldsScreen

    store = Store(tmp_path / "state")
    package = Path("src/sarasec/bundle/quality").resolve()
    register_package(store, package, package_digest(package))
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, loaded.path, loaded.digest
    )
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 30)) as pilot:

        async def wait_for(condition: Callable[[], bool]) -> None:
            async with asyncio.timeout(5):
                while not condition():
                    await pilot.pause(0.02)

        await pilot.press("down", "enter")
        await wait_for(lambda: app.selected_target is not None)
        await pilot.press("m")
        await wait_for(
            lambda: (
                isinstance(app.screen, ModulesScreen)
                and app.screen.is_mounted
                and "quality.coverage" in app.screen.visible_keys
            )
        )
        active = app.screen
        assert isinstance(active, ModulesScreen)
        modules: ModulesScreen = active
        modules.query_one(DataTable).move_cursor(row=modules.visible_keys.index("quality.coverage"))
        await pilot.press("enter")
        await wait_for(
            lambda: isinstance(app.screen, PluginSettingsScreen) and app.screen.is_mounted
        )
        await pilot.press("ctrl+f")
        await wait_for(lambda: isinstance(app.screen, PluginFieldsScreen) and app.screen.is_mounted)
        screen = app.screen
        assert isinstance(screen, PluginFieldsScreen)
        option = screen.query_one("#setting-min_line_percent", Input)
        assert option.disabled and option.value == "0"
        override = screen.query_one("#override-min_line_percent", Checkbox)
        override.focus()
        await wait_for(lambda: override.has_focus)
        await pilot.press("space")
        await wait_for(lambda: override.value and option.display and not option.disabled)
        await pilot.press("down")
        await wait_for(lambda: option.has_focus)
        option.value = "101"
        apply = screen.query_one("#apply-fields", Button)
        apply.focus()
        await wait_for(lambda: apply.has_focus)
        await pilot.press("enter")
        status = screen.query_one("#plugin-field-status", Static)
        await wait_for(lambda: "outside [0, 100]" in str(status.render()))
        option.value = "80"
        override.value = False
        inherited = screen.query_one("#default-min_line_percent", Static)
        await wait_for(lambda: inherited.display)
        assert not option.display and inherited.display and "0" in str(inherited.render())
        override.value = True
        await wait_for(lambda: not apply.has_class("-active") and option.display)
        apply.focus()
        await wait_for(lambda: apply.has_focus)
        await pilot.press("enter")

        def settings_applied() -> bool:
            if app.screen is not modules:
                return False
            config = modules.draft.manifest().plugin_checks.get("org.sarasec.quality/coverage")
            return config is not None and config.settings == {"min_line_percent": 80}

        await wait_for(settings_applied)


async def test_typed_plugin_fields_preserve_unicode_and_accept_explicit_empty_strings(
    tmp_path: Path,
) -> None:
    from textual.widgets import Button, Input

    from sarasec.plugins.descriptor import ConfigSchema, StringOption
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.plugin_fields import PluginFieldsScreen

    store = Store(tmp_path / "state")
    package = Path("src/sarasec/bundle/quality").resolve()
    register_package(store, package, package_digest(package))
    check = load_registry(store).check("quality.coverage")
    assert check is not None
    option = StringOption(type="string", max_length=100)
    descriptor = check.check.model_copy(
        update={"config": ConfigSchema(options={"name": option, "required_value": option})}
    )
    name = "team\u00a0name\u202e"
    settings: dict[str, object] = {"name": name}
    results: list[dict[str, object] | None] = []
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 30)) as pilot:
        screen = PluginFieldsScreen(replace(check, check=descriptor), settings)
        await app.push_screen(screen, results.append)
        field = screen.query_one("#setting-name", Input)
        assert "\u202e" not in field.value and "\\u202e" in field.value
        field.insert_text_at_cursor("\u202e")
        assert "\u202e" not in field.value
        screen.set_focus(screen.query_one("#apply-fields", Button))
        await pilot.press("enter")
        async with asyncio.timeout(5):
            while not results:
                await pilot.pause(0.02)
    assert results == [{"name": name, "required_value": ""}]


async def test_plugin_details_edit_and_unavailable_package(tmp_path: Path) -> None:
    import shutil

    from textual.widgets import DataTable, Input, Static

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.modules import DiffScreen, ModulesScreen, PluginSettingsScreen

    package = tmp_path / "quality"
    shutil.copytree(Path("src/sarasec/bundle/quality"), package)
    store = Store(tmp_path / "state")
    register_package(store, package, package_digest(package))
    path = tmp_path / "manifest.yaml"
    path.write_bytes(Path("examples/targets/demo/sarasec.yaml").read_bytes())
    loaded = load_manifest(path)
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    original = path.read_bytes()
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "m")
        assert isinstance(app.screen, ModulesScreen)
        screen = app.screen
        key = "org.sarasec.quality/coverage"
        table = screen.query_one(DataTable)
        assert key not in screen.visible_keys
        assert "quality.coverage" in screen.visible_keys
        table.move_cursor(row=screen.visible_keys.index("quality.coverage"))
        row = table.get_row_at(screen.visible_keys.index("quality.coverage"))
        assert "org.sarasec.quality" in str(row[-1])
        await pilot.press("v")
        assert "No session changes yet" in str(screen.query_one("#module-status", Static).render())
        await pilot.press("d")
        assert isinstance(app.screen, DiffScreen) and not app.screen.diff
        await pilot.press("escape", "space", "d")
        assert isinstance(app.screen, DiffScreen) and '"gate"' in app.screen.diff
        await pilot.resize_terminal(292, 30)
        await pilot.resize_terminal(80, 10)
        assert isinstance(app.screen, DiffScreen)
        await pilot.press("r", "n")
        assert isinstance(app.screen, DiffScreen) and app.screen.diff
        await pilot.press("r", "y")
        assert isinstance(app.screen, DiffScreen) and not app.screen.diff
        assert not screen.draft.diff()
        await pilot.press("escape", "enter")
        assert isinstance(app.screen, PluginSettingsScreen)
        dialog = app.screen
        field = dialog.query_one("#plugin-settings", Input)
        async with asyncio.timeout(5):
            while not dialog.is_mounted or not field.has_focus:
                await pilot.pause(0.02)
        status = dialog.query_one("#plugin-message", Static)
        field.value = '{"min_line_percent": 101}'
        await pilot.press("enter")
        async with asyncio.timeout(5):
            while "Invalid:" not in str(status.render()):
                await pilot.pause(0.02)
        field.value = '{"min_line_percent": 80}'
        await pilot.press("enter")
        async with asyncio.timeout(5):
            while app.screen is not screen or not screen.draft.diff():
                await pilot.pause(0.02)
        assert screen.draft.manifest().plugin_checks[key].settings["min_line_percent"] == 80
        assert path.read_bytes() == original
        await pilot.press("escape", "y")
    (package / "ruff_check.py").write_text("changed", encoding="utf-8")
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "m")
        assert isinstance(app.screen, ModulesScreen)
        screen = app.screen
        row = screen.query_one(DataTable).get_row_at(screen.visible_keys.index("quality.coverage"))
        assert "digest_mismatch" in str(row[-1])


async def test_alias_mode_can_be_repaired_after_plugin_upgrade(tmp_path: Path) -> None:
    import shutil

    import yaml
    from textual.widgets import DataTable

    from sarasec.core.planner import Context, PlanError, build_plan
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.modules import ModulesScreen

    package = tmp_path / "quality"
    shutil.copytree(Path("src/sarasec/bundle/quality"), package)
    descriptor = package / "sarasec-plugin.yaml"
    data = yaml.safe_load(descriptor.read_text(encoding="utf-8"))
    for check in data["checks"]:
        if check["id"] == "coverage":
            check["modes"] = ["off", "audit"]
    descriptor.write_text(yaml.safe_dump(data), encoding="utf-8")
    store = Store(tmp_path / "state")
    register_package(store, package, package_digest(package))
    path = tmp_path / "manifest.yaml"
    manifest_data = yaml.safe_load(Path("examples/targets/demo/sarasec.yaml").read_text())
    manifest_data["checks"]["quality"]["coverage"]["mode"] = "gate"
    path.write_text(yaml.safe_dump(manifest_data), encoding="utf-8")
    loaded = load_manifest(path)
    original = path.read_bytes()
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    registry = load_registry(store)
    direct_data = loaded.manifest.model_dump(mode="json")
    direct_data["plugin_checks"]["org.sarasec.quality/coverage"] = {"mode": "gate", "settings": {}}
    direct = ModuleDraft(type(loaded.manifest).model_validate(direct_data), registry)
    direct.cycle("org.sarasec.quality/coverage")
    assert direct.mode("org.sarasec.quality/coverage") == ("off", "draft")
    with pytest.raises(PlanError, match="mode 'gate' is not allowed"):
        build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL, registry)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 10)) as pilot:
        await pilot.press("down", "enter", "m")
        assert isinstance(app.screen, ModulesScreen)
        screen = app.screen
        table = screen.query_one(DataTable)
        table.move_cursor(row=screen.visible_keys.index("quality.coverage"))
        assert screen.draft.mode("quality.coverage")[0] == "gate"
        await pilot.press("space")
        assert screen.draft.mode("quality.coverage") == ("off", "draft")
        build_plan(screen.draft.manifest(), loaded.digest, "standard", Context.LOCAL, registry)
        await pilot.press("space")
        assert screen.draft.mode("quality.coverage")[0] == "audit"
        assert path.read_bytes() == original


def test_direct_profile_entry_remains_distinct_from_alias(tmp_path: Path) -> None:
    from sarasec.tui.modules import ModulesScreen

    package = Path("src/sarasec/bundle/quality").resolve()
    store = Store(tmp_path / "state")
    register_package(store, package, package_digest(package))
    registry = load_registry(store)
    manifest = load_manifest(Path("examples/targets/demo/sarasec.yaml")).manifest
    data = manifest.model_dump(mode="json")
    key = "org.sarasec.quality/coverage"
    data["profiles"]["direct"] = [key]
    screen = ModulesScreen(type(manifest).model_validate(data), registry)
    assert "quality.coverage" in screen.keys
    assert key in screen.keys
    assert "org.sarasec.quality/ruff" not in screen.keys


def test_diff_formatting_preserves_text_and_marks_changes() -> None:
    from sarasec.tui.modules import format_diff

    diff = '--- original\n+++ session draft\n@@ -1 +1 @@\n-  "mode": "off"\n+  "mode": "audit"\n'
    styled = format_diff(diff)
    assert styled.plain == diff
    assert any(span.style == "bold #b5cea8 on #355c3b" for span in styled.spans)
    assert any(span.style == "bold #f1aaaa on #783c3f" for span in styled.spans)
    assert any(span.style == "#9cdcfe" for span in styled.spans)  # JSON keys
    assert any(span.style == "#ce9178" for span in styled.spans)  # JSON strings


def _registered_demo(tmp_path: Path) -> tuple[Store, Path]:
    store = Store(tmp_path / "state")
    path = tmp_path / "manifest.yaml"
    path.write_bytes(Path("examples/targets/demo/sarasec.yaml").read_bytes())
    loaded = load_manifest(path)
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    package = Path("src/sarasec/bundle/quality").resolve()
    register_package(store, package, package_digest(package))
    return store, path


async def test_unreadable_plugin_descriptor_is_reported(tmp_path: Path) -> None:
    from contextlib import closing

    from textual.widgets import Static

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.modules import ModulesScreen

    store, _ = _registered_demo(tmp_path)
    with closing(store._connect()) as conn:
        conn.execute("UPDATE plugins SET descriptor_json = ?", ("{}",))
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "m")
        assert isinstance(app.screen, ModulesScreen)
        message = str(app.screen.query_one("#modules-help", Static).render())
        assert (
            "org.sarasec.quality" in message and "stored descriptor no longer validates" in message
        )
        assert "org.sarasec.quality/coverage" not in app.screen.visible_keys


async def test_registry_failure_does_not_open_modules_or_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from textual.widgets import Static

    from sarasec.plugins.registry import RegistryError
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.modules import ModulesScreen
    from sarasec.tui.plan import PlanScreen

    store, _ = _registered_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter")

        def fail(_: Store) -> None:
            raise RegistryError("registry unavailable")

        monkeypatch.setattr("sarasec.tui.app.load_registry", fail)
        await pilot.press("m")
        assert not isinstance(app.screen, ModulesScreen)
        assert "Cannot open modules: registry unavailable" in str(
            app.query_one("#selection", Static).render()
        )
        await pilot.press("p")
        assert not isinstance(app.screen, PlanScreen)
        assert "Cannot prepare plan: registry unavailable" in str(
            app.query_one("#selection", Static).render()
        )


async def test_plugin_settings_editor_works_in_short_terminal(tmp_path: Path) -> None:
    from textual.widgets import DataTable, Input

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.modules import ModulesScreen, PluginSettingsScreen

    store, path = _registered_demo(tmp_path)
    original = path.read_bytes()
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 10)) as pilot:
        await pilot.press("down", "enter", "m")
        assert isinstance(app.screen, ModulesScreen)
        screen = app.screen
        table = screen.query_one(DataTable)
        selected_row = screen.visible_keys.index("quality.coverage")
        table.move_cursor(row=selected_row)
        await pilot.resize_terminal(60, 10)
        for _ in range(30):
            if len(table.columns) == 2:
                break
            await pilot.pause(0.1)
        assert len(table.columns) == 2 and table.cursor_row == selected_row
        await pilot.press("enter")
        assert isinstance(app.screen, PluginSettingsScreen)
        field = app.screen.query_one(Input)
        # Textual scrolls the focused field into view with an animation, which may still
        # be in progress on slower CI runners when the key press has returned.
        for _ in range(30):
            if app.screen.region.contains_region(field.region):
                break
            await pilot.pause(0.1)
        assert field.has_focus and app.screen.region.contains_region(field.region)
        field.value = '{"min_line_percent": 80}'
        await pilot.press("escape")
        assert isinstance(app.screen, ModulesScreen) and not screen.draft.diff()
        await pilot.press("enter")
        app.screen.query_one(Input).value = '{"min_line_percent": 80}'
        await pilot.press("enter")
        assert isinstance(app.screen, ModulesScreen)
        assert screen.draft.manifest().plugin_checks["org.sarasec.quality/coverage"].settings == {
            "min_line_percent": 80
        }
    assert path.read_bytes() == original


async def test_plugin_details_keep_settings_visible_while_browsing(tmp_path: Path) -> None:
    from textual.containers import VerticalScroll
    from textual.widgets import DataTable, Input, Static

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.modules import ModulesScreen, PluginSettingsScreen

    store = Store(tmp_path / "state")
    package = Path("src/sarasec/bundle/quality").resolve()
    register_package(store, package, package_digest(package))
    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 10)) as pilot:
        await pilot.press("down", "enter", "m")
        assert isinstance(app.screen, ModulesScreen)
        screen = app.screen
        screen.query_one(DataTable).move_cursor(row=screen.visible_keys.index("quality.coverage"))
        await pilot.press("enter")
        assert isinstance(app.screen, PluginSettingsScreen)
        modal = app.screen
        field = modal.query_one(Input)
        heading = modal.query_one("#plugin-heading", Static)
        details = modal.query_one("#plugin-scroll", VerticalScroll)
        assert field.has_focus and modal.region.contains_region(field.region)
        assert modal.region.contains_region(heading.region)
        await pilot.press("tab")
        assert details.has_focus
        await pilot.press("end")
        await pilot.pause(0.5)
        assert modal.region.contains_region(field.region)
        assert modal.region.contains_region(heading.region)
        await pilot.press("shift+tab")
        assert field.has_focus
        field.value = '{"min_line_percent": 80}'
        await pilot.press("enter")
        assert isinstance(app.screen, ModulesScreen)
        assert screen.draft.manifest().plugin_checks["org.sarasec.quality/coverage"].settings == {
            "min_line_percent": 80
        }


async def test_advice_preview_uses_the_cli_request_without_sending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json
    from threading import Event
    from typing import Any

    import yaml
    from policy_support import finding, module, record, sealed
    from rich.syntax import Syntax
    from textual.widgets import Button, Checkbox, DataTable, Input, ListView, Static
    from tui_render_support import render_text
    from typer.testing import CliRunner

    from sarasec.advisory import ollama
    from sarasec.advisory.contract import OPENAI_MODEL
    from sarasec.bundle import BUNDLE_DIR
    from sarasec.cli.app import app as cli_app
    from sarasec.tui.advice import AdvicePreviewScreen
    from sarasec.tui.app import HelpScreen, WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.modules import ModulesScreen, PluginSettingsScreen
    from sarasec.tui.request_preview import RequestPreviewScreen

    def unexpected_send(*args: object, **kwargs: object) -> None:
        pytest.fail("The preview must never request advice")

    prepare = ollama.prepare
    started, resume = Event(), Event()

    def prepare_after_help(*args: Any, **kwargs: Any) -> Any:
        started.set()
        assert resume.wait(timeout=15)
        return prepare(*args, **kwargs)

    monkeypatch.setattr(ollama, "generate", unexpected_send)
    monkeypatch.setattr(ollama, "prepare", prepare_after_help)
    source = sealed(record(module(findings=(finding(message="PRIVATE_DIAGNOSTIC"),))))
    (tmp_path / "source.json").write_text(source.model_dump_json(), encoding="utf-8")
    (tmp_path / "review.patch").write_text(
        "diff --git a/src/a.py b/src/a.py\nindex a00abcd..b00abcd 100644\n"
        "--- a/src/a.py\n+++ b/src/a.py\n"
        '@@ -1 +1,2 @@\n line\n+api_token = "private-value"\n',
        encoding="utf-8",
    )
    path = tmp_path / "sarasec.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "target": {
                    "id": source.target_id,
                    "repository": source.repository,
                    "languages": ["python"],
                },
                "plugin_checks": {
                    ollama.OWNER: {
                        "mode": "advisory",
                        "settings": {
                            "target_id": source.target_id,
                            "repository": source.repository,
                            "source_report": "source.json",
                            "receipt": "advice.json",
                            "allowed_modules": ["quality.ruff"],
                            "provider": "openai",
                            "model": OPENAI_MODEL,
                            "max_cost_micro_usd": 1000,
                            "allow_diff_context": True,
                            "allow_cloud_diff_context": True,
                            "diff_context": "review.patch",
                            "diff_paths": ["src/a.py"],
                        },
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    package = BUNDLE_DIR / "security"
    register_package(store, package, package_digest(package))
    store.register_target(source.target_id, source.repository, path, loaded.digest)
    app = WorkbenchApp(RegistryTargetSource(store))
    args = ["assist", "review", "--manifest", str(path), "--repo", str(tmp_path)]

    async with app.run_test(size=(100, 28)) as pilot:

        async def wait_for(condition: Callable[[], bool]) -> None:
            async with asyncio.timeout(5):
                while not condition():
                    await pilot.pause(0.02)

        targets = app.query_one("#targets", ListView)
        await wait_for(lambda: targets.has_focus and bool(targets.children))
        await pilot.press("down", "enter")
        await wait_for(lambda: app.selected_target is not None)
        await pilot.press("m")
        await wait_for(
            lambda: (
                isinstance(app.screen, ModulesScreen)
                and "assist.llm_review" in app.screen.visible_keys
            )
        )
        modules = app.screen
        assert isinstance(modules, ModulesScreen)
        table = modules.query_one(DataTable)
        table.move_cursor(row=modules.visible_keys.index("assist.llm_review"))
        table.focus()
        await wait_for(lambda: table.has_focus)
        await pilot.press("enter")
        await wait_for(
            lambda: isinstance(app.screen, PluginSettingsScreen) and app.screen.is_mounted
        )
        await pilot.press("ctrl+r")
        await wait_for(
            lambda: isinstance(app.screen, AdvicePreviewScreen) and app.screen.is_mounted
        )
        screen = app.screen
        checkout = screen.query_one("#advice-checkout", Input)
        patch = screen.query_one("#advice-preview-patch", Checkbox)
        button = screen.query_one("#advice-preview-request", Button)
        status = screen.query_one("#advice-status", Static)

        async def submit() -> None:
            await wait_for(lambda: not button.has_class("-active") and not button.disabled)
            button.focus()
            await pilot.press("enter")

        await pilot.resize_terminal(80, 10)
        checkout.focus()
        await pilot.press("down")
        assert patch.has_focus
        await pilot.press("down")
        assert button.has_focus
        await pilot.press("up", "up")
        assert checkout.has_focus
        await submit()
        await wait_for(lambda: "Enter the checkout directory" in str(status.content))
        assert screen.region.contains_region(status.region)
        checkout.value = str(tmp_path)
        assert not patch.value

        for include_diff in (False, True):
            patch.value = include_diff
            await submit()
            if not include_diff:
                try:
                    await wait_for(started.is_set)
                    await pilot.press("question_mark")
                    await wait_for(lambda: isinstance(app.screen, HelpScreen))
                finally:
                    resume.set()
                await app.workers.wait_for_complete()
                assert isinstance(app.screen, HelpScreen)
                await pilot.press("escape")
            await wait_for(
                lambda: isinstance(app.screen, RequestPreviewScreen) and app.screen.is_mounted
            )
            summary = app.screen.query_one("#request-summary", Static)
            output = app.screen.query_one("#request-body", Static)
            assert summary.display and not output.display
            text = render_text(summary.content)
            assert "Provider" in text and "openai" in text
            assert "Approval configured" in text and "Cost ceiling" in text
            assert "Confirmation" in text
            await pilot.resize_terminal(36, 12)
            narrow = render_text(summary.content, width=36)
            assert "Details" in narrow and "Value" not in narrow
            assert "Data scope" in narrow and "openai" in narrow
            await pilot.resize_terminal(80, 10)
            assert ("Redacted patch" in text) is include_diff
            assert "private-value" not in text
            await pilot.press("v")
            assert output.display and not summary.display
            assert isinstance(output.content, Syntax)
            await wait_for(
                lambda: app.screen.query_one("#request-body").region.overlaps(app.screen.region)
            )
            assert output.region.y < app.screen.region.bottom - 2
            result = CliRunner().invoke(
                cli_app, [*args, "--include-diff"] if include_diff else args
            )
            assert result.exit_code == 0, result.output
            assert json.loads(output.content.code) == json.loads(result.output)
            assert "PRIVATE_DIAGNOSTIC" not in output.content.code
            assert "private-value" not in output.content.code
            assert ("[REDACTED]" in output.content.code) is include_diff
            await pilot.press("v")
            assert summary.display and not output.display
            await pilot.press("escape")
            await wait_for(lambda: app.screen is screen)

        checkout.value = str(tmp_path / "missing")
        await submit()
        await wait_for(lambda: "cannot read the configured source report" in str(status.content))
        await pilot.press("escape")
        assert isinstance(app.screen, PluginSettingsScreen)
    assert not (tmp_path / "advice.json").exists()


@pytest.mark.parametrize("region", ["eu", "self_hosted"])
async def test_posthog_request_preview_from_plugin_draft(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, region: str
) -> None:
    import json
    from urllib.parse import parse_qs, urlsplit

    from textual.widgets import Button, Input, Select, Static
    from tui_render_support import render_text

    from sarasec.bundle import BUNDLE_DIR
    from sarasec.cli import signals
    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.modules import PluginSettingsScreen
    from sarasec.tui.posthog import PostHogPreviewScreen
    from sarasec.tui.request_preview import RequestPreviewScreen

    def unexpected_request(*args: object) -> None:
        pytest.fail("A preview does not fetch from PostHog")

    monkeypatch.setattr(signals, "_get", unexpected_request)
    store = Store(tmp_path / "state")
    package = BUNDLE_DIR / "security"
    register_package(store, package, package_digest(package))
    check = load_registry(store).check("signals.posthog")
    assert check is not None
    settings = {"project_id": 17, "region": region}
    if region == "eu":
        # Older registered bundles support cloud previews without an origin field.
        options = {
            name: option for name, option in check.check.config.options.items() if name != "origin"
        }
        descriptor = check.check.model_copy(
            update={"config": check.check.config.model_copy(update={"options": options})}
        )
        check = replace(check, check=descriptor)
    else:
        settings["origin"] = "https://posthog.example:8443"
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 18)) as pilot:

        async def wait_for(condition: Callable[[], bool]) -> None:
            async with asyncio.timeout(5):
                while not condition():
                    await pilot.pause(0.02)

        editor = PluginSettingsScreen(check, {})
        await app.push_screen(editor)
        editor.query_one("#plugin-settings", Input).value = json.dumps(settings)
        await pilot.press("ctrl+r")
        await wait_for(
            lambda: isinstance(app.screen, PostHogPreviewScreen) and app.screen.is_mounted
        )
        form = app.screen
        assert isinstance(form, PostHogPreviewScreen)
        select = form.query_one("#posthog-source", Select)
        await wait_for(lambda: select.has_focus)
        await pilot.press("enter")
        await wait_for(lambda: select.expanded)
        await pilot.press("escape")
        await wait_for(lambda: form.is_active and not select.expanded and select.has_focus)
        await pilot.press("down")
        limit = form.query_one("#posthog-limit", Input)
        assert limit.has_focus
        limit.value = "12"
        lookback = form.query_one("#posthog-lookback", Input)
        await wait_for(lambda: lookback.display == (region == "eu"))
        button = form.query_one("#posthog-preview", Button)
        button.focus()
        await wait_for(lambda: button.has_focus)
        await pilot.press("enter")
        await wait_for(lambda: isinstance(app.screen, RequestPreviewScreen))
        screen = app.screen
        assert isinstance(screen, RequestPreviewScreen)
        summary = screen.query_one("#request-summary", Static)
        text = render_text(summary.content)
        assert "Required credential scope" in text and "Scope not verified by preview" in text
        assert "Maximum results" in text and "12" in text
        preview = json.loads(screen.body)
        url = urlsplit(preview["url"])
        assert url.scheme == "https" and "/api/projects/17/" in url.path
        assert parse_qs(url.query)["limit"] == ["12"]
        if region == "eu":
            assert url.netloc == "eu.posthog.com"
            assert preview["required_scope"] == "signal_scout:read"
        else:
            assert url.netloc == "posthog.example:8443"
            assert preview["required_scope"] == "error_tracking:read"
        await pilot.press("escape")
        await wait_for(lambda: app.screen is form)
        await pilot.press("escape")
        await wait_for(lambda: app.screen is editor)
        assert editor.settings == {}


def test_advice_summary_distinguishes_approval_from_ci_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sarasec.tui.advice import _request_facts

    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    rows = dict(
        _request_facts(
            {
                "provider": "openai",
                "model": "synthetic-model",
                "origin": "https://api.openai.com",
                "sends_source": False,
                "selected_findings": 2,
                "retain_advice": False,
                "allow_cloud_review": True,
                "preview_digest": "synthetic-digest",
                "limits": {
                    "max_input_tokens": 1024,
                    "max_output_tokens": 512,
                    "max_total_tokens": 1536,
                    "timeout_s": 30,
                    "max_cost_micro_usd": 1000,
                },
            }
        )
    )
    assert rows["Approval configured"] == "Yes"
    assert rows["Dispatch restriction"] == "Cloud requests are disabled in CI."
    assert "confirmation digest" in str(rows["Confirmation"])
