"""Read-only operator diagnostics for the workbench runtime and plugin registry."""

from __future__ import annotations

import asyncio
import platform
import shutil
import sqlite3
import sys
from importlib.metadata import PackageNotFoundError, version

from rich.table import Table
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Header, Static

from sarasec.core.executor import sandbox_available
from sarasec.core.store import Store, StoreError
from sarasec.plugins.registry import Availability, RegistryError, load_registry
from sarasec.tui.findings import clean
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.tables import report_table

_PACKAGE_STATES = {
    Availability.AVAILABLE: "Verified package",
    Availability.INCOMPATIBLE: "Incompatible host API",
    Availability.MISSING: "Package missing",
    Availability.DIGEST_MISMATCH: "Package changed",
    Availability.INVALID: "Invalid descriptor",
}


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
        ("Git", "Found" if shutil.which("git") else "Missing", "Launcher PATH"),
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
        tools: set[tuple[str, str]] = set()
        for plugin in plugins:
            rows.append(
                (
                    plugin.plugin_id,
                    _PACKAGE_STATES[plugin.availability],
                    f"Version {plugin.version}",
                )
            )
            if plugin.descriptor is not None:
                tools.update(
                    (requirement.name, requirement.version or "any version")
                    for check in plugin.descriptor.checks
                    for requirement in check.tools
                )
        for name, requirement in sorted(tools):
            rows.append((name, "Declared tool", requirement))
    return rows


class DiagnosticsScreen(Screen[None]):
    AUTO_FOCUS = "#diagnostics-content"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("c", "copy_summary", "Copy"),
        Binding("v", "toggle_text", "Text"),
    ]
    CSS = """
    #diagnostics-content { height: 1fr; padding: 0 1; }
    #diagnostics-content Static { height: auto; }
    """

    def __init__(self, store: Store) -> None:
        super().__init__()
        self.store = store
        self.summary = ""
        self.inventory: Table | None = None
        self.show_text = False

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="diagnostics-content"):
            yield Static(Text("DIAGNOSTICS", style="bold cyan"), markup=False)
            yield Static(
                "Plan shows adapter availability. Required executables are looked up "
                "during a run.",
                markup=False,
            )
            yield Static("Reading diagnostics…", id="diagnostics-report", markup=False)
        yield ShortcutFooter(include_app_navigation=False)

    @work(exclusive=True)
    async def on_mount(self) -> None:
        rows = await asyncio.to_thread(_inventory, self.store)
        table = report_table()
        table.add_column("Component", style="bold", ratio=4, overflow="fold")
        table.add_column("Details", ratio=6, overflow="fold")
        for name, value, detail in rows:
            if value in {"Available", "Found", "Verified package"}:
                style = "green"
            elif value in {"Empty", "Not applicable", "Declared tool"}:
                style = "dim"
            elif value in {*_PACKAGE_STATES.values(), "Unavailable", "Missing"}:
                style = "yellow"
            else:
                style = ""
            cell = Text(clean(value), style=style)
            if detail:
                cell.append(f" · {clean(detail)}")
            table.add_row(Text(clean(name)), cell)
        self.summary = "\n".join(
            f"{clean(name)}: {clean(value)}" + (f" · {clean(detail)}" if detail else "")
            for name, value, detail in rows
        )
        self.inventory = table
        self.query_one("#diagnostics-report", Static).update(table)
        self.refresh_bindings()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        return bool(self.summary) if action in {"copy_summary", "toggle_text"} else True

    def action_copy_summary(self) -> None:
        if self.summary:
            self.app.copy_to_clipboard(self.summary)
            manual = (
                "Use the terminal selection controls for manual copy."
                if self.show_text
                else "Press V for text, then use the terminal selection controls."
            )
            self.notify(f"Clipboard copy requested. {manual}")

    def action_toggle_text(self) -> None:
        if self.inventory is not None:
            self.show_text = not self.show_text
            report = self.query_one("#diagnostics-report", Static)
            report.update(Text(self.summary, overflow="fold") if self.show_text else self.inventory)

    def action_back(self) -> None:
        self.app.pop_screen()
