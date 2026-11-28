"""Exercise the keyboard-first diagnostics view without probing the host."""

from pathlib import Path

import pytest
from textual.containers import VerticalScroll
from textual.widgets import Static

from sarasec.core.store import Store
from sarasec.plugins.registry import RegistryError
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
        await pilot.press("f2")
        screen = app.screen
        assert isinstance(screen, diagnostics.DiagnosticsScreen)
        await app.workers.wait_for_complete()
        await pilot.resize_terminal(36, 12)
        assert screen.focused is screen.query_one(VerticalScroll)
        await pilot.press("c")
        assert len(copied) == 1
        assert "Python:" in copied[0] and "Textual:" in copied[0]
        assert "Plugin registry: Empty" in copied[0]
        assert str(tmp_path) not in copied[0]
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
