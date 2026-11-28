"""Read-only operator diagnostics for the workbench runtime and plugin registry."""

from __future__ import annotations

import asyncio
import platform
import sqlite3
import sys
from importlib.metadata import PackageNotFoundError, version

from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Header, Static

from sarasec.core.executor import sandbox_available
from sarasec.core.store import Store, StoreError
from sarasec.plugins.registry import RegistryError, load_registry
from sarasec.tui.findings import clean
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.tables import report_table


def _version(distribution: str) -> str:
    try:
        return version(distribution)
    except PackageNotFoundError:
        return "not recorded"


def _inventory(store: Store) -> list[tuple[str, str, str]]:
    rows = [
        ("SaraSec", _version("sarasec-quality-workbench"), ""),
        ("Python", platform.python_version(), sys.platform),
        ("Textual", _version("textual"), ""),
    ]
    if sys.platform == "win32":
        rows.append(("POSIX sandbox", "Not applicable", "Windows uses separate execution rules."))
    else:
        try:
            available = sandbox_available()
        except OSError:
            available = False
        outcome = "Available" if available else "Unavailable"
        rows.append(("POSIX sandbox", outcome, "Local confinement probe"))
    try:
        plugins = load_registry(store).plugins
    except (RegistryError, StoreError, sqlite3.Error, OSError):
        rows.append(("Plugin registry", "Unavailable", "Could not read installed plugins."))
    else:
        if not plugins:
            rows.append(("Plugin registry", "Empty", "No plugins are registered."))
        for plugin in plugins:
            state = "Available" if plugin.available else "Unavailable"
            rows.append((clean(plugin.plugin_id), state, f"Version {clean(plugin.version)}"))
    return rows


class DiagnosticsScreen(Screen[None]):
    AUTO_FOCUS = "#diagnostics-content"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("c", "copy_summary", "Copy"),
    ]
    CSS = """
    #diagnostics-content { height: 1fr; padding: 0 1; }
    #diagnostics-content Static { height: auto; }
    #diagnostics-feedback { margin-top: 1; }
    """

    def __init__(self, store: Store) -> None:
        super().__init__()
        self.store = store
        self.summary = ""

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="diagnostics-content"):
            yield Static(Text("DIAGNOSTICS", style="bold cyan"), markup=False)
            yield Static("Local runtime and registered plugins. No checks run.", markup=False)
            yield Static("Reading diagnostics…", id="diagnostics-report", markup=False)
            yield Static("", id="diagnostics-feedback", markup=False)
        yield ShortcutFooter(include_app_navigation=False)

    @work(exclusive=True)
    async def on_mount(self) -> None:
        rows = await asyncio.to_thread(_inventory, self.store)
        table = report_table()
        table.add_column("Component", style="bold", ratio=4, overflow="fold")
        table.add_column("Details", ratio=6, overflow="fold")
        for name, value, detail in rows:
            style = {"Available": "green", "Unavailable": "yellow", "Empty": "dim"}.get(value)
            cell = Text(clean(value), style=style)
            if detail:
                cell.append(f" · {clean(detail)}")
            table.add_row(Text(name), cell)
        self.summary = "\n".join(
            f"{clean(name)}: {clean(value)}" + (f" · {clean(detail)}" if detail else "")
            for name, value, detail in rows
        )
        self.query_one("#diagnostics-report", Static).update(table)
        self.refresh_bindings()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        return bool(self.summary) if action == "copy_summary" else True

    def action_copy_summary(self) -> None:
        if self.summary:
            self.app.copy_to_clipboard(self.summary)
            self.query_one("#diagnostics-feedback", Static).update("Clipboard copy requested.")

    def action_back(self) -> None:
        self.app.pop_screen()
