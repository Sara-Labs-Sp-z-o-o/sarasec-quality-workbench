"""Exercise the TUI with real synthetic registry entries and keyboard input."""

from pathlib import Path

import pytest
from textual.geometry import Offset
from textual.widgets import ListItem, Select, Static
from typer.testing import CliRunner

from sarasec.cli.app import app as cli_app
from sarasec.config.loader import load_manifest
from sarasec.core.store import Store
from sarasec.tui.app import HelpScreen, WorkbenchApp
from sarasec.tui.models import RegistryTargetSource


def register_demo(tmp_path: Path) -> tuple[Store, Path]:
    source = Path("examples/targets/demo/sarasec.yaml")
    manifest = tmp_path / "target.yaml"
    manifest.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    loaded = load_manifest(manifest)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, manifest, loaded.digest
    )
    return store, manifest


async def test_empty_registry(tmp_path: Path) -> None:
    app = WorkbenchApp(RegistryTargetSource(Store(tmp_path / "state")))
    async with app.run_test(size=(80, 24)):
        assert "No targets registered" in str(app.query_one("#status", Static).render())
        assert app.query_one("#profile", Select).disabled


async def test_target_profile_help_and_quit(tmp_path: Path) -> None:
    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter")
        assert app.selected_target is not None
        assert app.selected_target.id == "demo-app"
        select = app.query_one("#profile", Select)
        assert select.value == "standard"
        select.focus()
        await pilot.press("enter", "down", "enter")
        assert select.value != "standard"
        assert select.value in app.selected_target.profiles
        await pilot.press("question_mark")
        assert isinstance(app.screen, HelpScreen)
        await pilot.press("escape")
        assert not isinstance(app.screen, HelpScreen)
        await pilot.press("q")
        assert not app.is_running


async def test_selection_reaches_profile_in_short_terminal(tmp_path: Path) -> None:
    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 10)) as pilot:
        await pilot.press("down", "enter")
        await pilot.pause()
        profile = app.query_one("#profile", Select)
        content = app.query_one("#content")
        assert app.selected_target is not None
        assert app.focused is profile
        assert content.region.contains_region(profile.region)
        await pilot.press("enter")
        assert profile.expanded


async def test_stale_mouse_position_after_resize(tmp_path: Path) -> None:
    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 30)) as pilot:
        app.mouse_position = Offset(20, 20)
        await pilot.resize_terminal(80, 10)
        await pilot.pause()
        assert not app.query_one(ListItem).is_mouse_over
        await pilot.press("down", "enter")
        assert app.selected_target is not None


async def test_invalid_manifest_is_not_offered_as_ready(tmp_path: Path) -> None:
    store, manifest = register_demo(tmp_path)
    manifest.write_text("schema_version: invalid", encoding="utf-8")
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter")
        assert "Invalid:" in str(app.query_one("#selection", Static).render())
        assert app.query_one("#profile", Select).disabled


@pytest.mark.parametrize("error", [RuntimeError("symlink loop"), OSError("resolution failed")])
async def test_manifest_resolution_failure_is_visible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    store, manifest = register_demo(tmp_path)
    original_resolve = Path.resolve

    def resolve(path: Path, strict: bool = False) -> Path:
        if path == manifest:
            raise error
        return original_resolve(path, strict=strict)

    monkeypatch.setattr(Path, "resolve", resolve)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.press("down", "enter")
        assert "cannot resolve manifest path" in str(app.query_one("#selection", Static).render())
        assert app.query_one("#profile", Select).disabled


def test_changed_identity_requires_registration(tmp_path: Path) -> None:
    store, manifest = register_demo(tmp_path)
    manifest.write_text(manifest.read_text().replace("id: demo-app", "id: other"))
    target = RegistryTargetSource(store).list_targets()[0]
    assert target.error is not None and "identity changed" in target.error


def test_cli_exposes_tui() -> None:
    result = CliRunner().invoke(cli_app, ["--help"])
    assert result.exit_code == 0
    assert "tui" in result.output


async def test_registry_error_is_visible(tmp_path: Path) -> None:
    state = tmp_path / "file"
    state.write_text("not a directory")
    app = WorkbenchApp(RegistryTargetSource(Store(state)))
    async with app.run_test(size=(80, 24)):
        assert "Unable to load target registry" in str(app.query_one("#status", Static).render())


async def test_command_palette_opens(tmp_path: Path) -> None:
    app = WorkbenchApp(RegistryTargetSource(Store(tmp_path / "state")))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("ctrl+p")
        assert len(app.screen_stack) == 2
        await pilot.press("escape")
        assert len(app.screen_stack) == 1
