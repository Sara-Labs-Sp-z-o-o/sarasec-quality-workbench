"""Plugin-backed module drafts use the shared registry and validation."""

from pathlib import Path

import pytest

from sarasec.config.loader import load_manifest
from sarasec.core.store import Store
from sarasec.plugins.config import CheckConfigError
from sarasec.plugins.package import package_digest
from sarasec.plugins.registry import load_registry, register_package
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


async def test_plugin_details_edit_and_unavailable_package(tmp_path: Path) -> None:
    import shutil

    from textual.widgets import DataTable, Input, Static

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.modules import ModulesScreen, PluginSettingsScreen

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
        table.move_cursor(row=screen.visible_keys.index(key))
        await pilot.press("enter")
        assert isinstance(app.screen, PluginSettingsScreen)
        field = app.screen.query_one(Input)
        field.value = '{"min_line_percent": 101}'
        await pilot.press("enter")
        assert "Invalid:" in str(app.screen.query_one("#plugin-message", Static).render())
        field.value = '{"min_line_percent": 80}'
        await pilot.press("enter")
        assert isinstance(app.screen, ModulesScreen)
        assert screen.draft.manifest().plugin_checks[key].settings["min_line_percent"] == 80
        assert path.read_bytes() == original
        await pilot.press("escape", "y")
    (package / "ruff_check.py").write_text("changed", encoding="utf-8")
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "m")
        assert isinstance(app.screen, ModulesScreen)
        screen = app.screen
        row = screen.query_one(DataTable).get_row_at(screen.visible_keys.index(key))
        assert row[-1] == "digest_mismatch"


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
