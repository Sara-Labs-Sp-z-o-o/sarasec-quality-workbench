"""Exercise the keyboard-first diagnostics view without running real checks."""

from pathlib import Path

import pytest
from rich.table import Table
from rich.text import Text
from textual.containers import VerticalScroll
from textual.widgets import Static

from sarasec.core.store import Store
from sarasec.plugins.registry import Availability, InstalledPlugin, PluginRegistry, RegistryError
from sarasec.tui import diagnostics
from sarasec.tui.app import WorkbenchApp
from sarasec.tui.models import RegistryTargetSource


async def test_open_and_copy_diagnostics(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store(tmp_path / "state")
    app = WorkbenchApp(RegistryTargetSource(store))
    copied: list[str] = []
    monkeypatch.setattr(app, "copy_to_clipboard", copied.append)
    monkeypatch.setattr(diagnostics, "sandbox_available", lambda: False)
    async with app.run_test(size=(100, 28)) as pilot:
        home = app.screen
        await pilot.press("f2", "r", "h")
        screen = app.screen
        assert isinstance(screen, diagnostics.DiagnosticsScreen)
        assert not {"m", "p", "r", "h", "o"} & screen.active_bindings.keys()
        await app.workers.wait_for_complete()
        await pilot.resize_terminal(36, 12)
        assert screen.focused is screen.query_one(VerticalScroll)
        await pilot.press("c")
        assert len(copied) == 1
        assert "Python:" in copied[0] and "Textual:" in copied[0]
        assert "Plugin registry: Empty" in copied[0]
        assert str(tmp_path) not in copied[0]
        report = screen.query_one("#diagnostics-report", Static)
        await pilot.press("v")
        source = report.content
        assert isinstance(source, Text) and source.plain == copied[0]
        await pilot.press("v")
        assert isinstance(report.content, Table)
        await pilot.press("escape")
        assert app.screen_stack[-1] is home


async def test_diagnostics_keeps_runtime_visible_when_registry_cannot_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable(store: Store) -> None:
        raise RegistryError("private registry details")

    monkeypatch.setattr(diagnostics, "load_registry", unavailable)
    monkeypatch.setattr(diagnostics, "sandbox_available", lambda: False)
    app = WorkbenchApp(RegistryTargetSource(Store(tmp_path / "state")))
    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("f2")
        await app.workers.wait_for_complete()
        screen = app.screen
        assert isinstance(screen, diagnostics.DiagnosticsScreen)
        assert "SaraSec" in screen.summary and "Plugin registry: Unavailable" in screen.summary
        assert "private registry details" not in screen.summary
        assert screen.query_one("#diagnostics-report", Static).content


def test_diagnostics_distinguishes_package_registration_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry = PluginRegistry(
        InstalledPlugin(state.value, "1.0.0", "", "/private/path", "", None, state)
        for state in Availability
    )
    monkeypatch.setattr(diagnostics, "load_registry", lambda store: registry)
    monkeypatch.setattr(diagnostics, "sandbox_available", lambda: False)
    rows = diagnostics._inventory(Store(tmp_path / "state"))
    assert ("missing", "Package missing", "Version 1.0.0") in rows
    assert ("digest_mismatch", "Package changed", "Version 1.0.0") in rows
    assert ("incompatible", "Incompatible host API", "Version 1.0.0") in rows
    assert "/private/path" not in str(rows)
