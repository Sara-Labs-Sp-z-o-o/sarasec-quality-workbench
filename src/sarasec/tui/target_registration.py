"""Validate and register a target manifest from the Targets screen."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Header, Input, Label, Static

from sarasec.config.loader import ConfigError, load_manifest
from sarasec.core.store import Store, StoreError
from sarasec.tui.findings import clean
from sarasec.tui.footer import ShortcutFooter


def _register(store: Store, value: str) -> str:
    path = Path(value).expanduser().resolve(strict=True)
    if not path.is_file():
        raise ConfigError("Choose a regular manifest file.")
    loaded = load_manifest(path)
    target = loaded.manifest.target
    store.register_target(target.id, target.repository, loaded.path, loaded.digest, replace=False)
    return target.id


class RegistrationFormScroll(VerticalScroll, can_focus=False):
    pass


class TargetRegistrationScreen(Screen[str | None]):
    AUTO_FOCUS = "#manifest-path"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("down", "focus_next", priority=True, show=False),
        Binding("up", "focus_previous", priority=True, show=False),
        Binding("pagedown", "page_form(1)", "Details", priority=True),
        Binding("pageup", "page_form(-1)", show=False, priority=True),
    ]
    CSS = """
    #target-form { height: 1fr; padding: 0 1; }
    #target-form Static { height: auto; }
    #manifest-path { width: 100%; }
    #register-target { margin-top: 1; }
    #registration-status { height: auto; padding: 0 1; }
    """

    def __init__(self, store: Store) -> None:
        super().__init__()
        self.store = store
        self.busy = False
        self.quit_requested = False
        self.has_errors = False

    def compose(self) -> ComposeResult:
        yield Header()
        with RegistrationFormScroll(id="target-form"):
            yield Static(Text("ADD TARGET", style="bold cyan"), markup=False)
            yield Static(
                "Choose an existing manifest. Registration stores its location in SaraSec.",
                markup=False,
            )
            yield Label("Manifest path")
            yield Input(placeholder="path/to/sarasec.yaml", id="manifest-path")
            yield Button("Add target", id="register-target")
            yield Static("", id="registration-errors", markup=False)
        yield Static("", id="registration-status", markup=False)
        yield ShortcutFooter(include_app_navigation=False)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        if not self.busy:
            self.set_focus(self.query_one("#register-target", Button))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if not self.busy and event.button.id == "register-target":
            self._submit()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in {"back", "focus_next", "focus_previous"}:
            return not self.busy
        if action == "page_form":
            return self.has_errors
        return True

    def action_focus_next(self) -> None:
        self.focus_next()

    def action_focus_previous(self) -> None:
        self.focus_previous()

    def action_page_form(self, direction: int) -> None:
        form = self.query_one("#target-form", RegistrationFormScroll)
        if direction > 0:
            form.scroll_page_down(animate=False)
        else:
            form.scroll_page_up(animate=False)

    def action_back(self) -> None:
        self.dismiss(None)

    def defer_quit(self) -> bool:
        if not self.busy:
            return False
        self.quit_requested = True
        self.query_one("#registration-status", Static).update("Finishing registration…")
        return True

    @work(exclusive=True)
    async def _submit(self) -> None:
        field = self.query_one("#manifest-path", Input)
        button = self.query_one("#register-target", Button)
        status = self.query_one("#registration-status", Static)
        errors = self.query_one("#registration-errors", Static)
        errors.update("")
        self.has_errors = False
        value = field.value
        if not value.strip():
            status.update(Text("Enter a manifest path.", style="yellow"))
            self.set_focus(field)
            self.refresh_bindings()
            return
        self.busy = field.disabled = button.disabled = True
        self.refresh_bindings()
        status.update("Validating manifest…")
        try:
            target_id = await asyncio.to_thread(_register, self.store, value)
        except (ConfigError, OSError, RuntimeError, StoreError, ValueError, sqlite3.Error) as exc:
            details = Text(f"Cannot add target: {clean(exc)}", style="red", overflow="fold")
            if isinstance(exc, ConfigError):
                for problem in exc.problems[:5]:
                    details.append(f"\n• {clean(problem)}")
                if len(exc.problems) > 5:
                    details.append(f"\n{len(exc.problems) - 5} more validation problems.")
            status.update(Text("Registration failed. Page Down shows the details.", style="red"))
            errors.update(details)
            self.has_errors = True
            self.busy = field.disabled = button.disabled = False
            if not self.quit_requested:
                self.set_focus(field)
                self.refresh_bindings()
        else:
            self.busy = False
            if not self.quit_requested:
                self.dismiss(target_id)
        if self.quit_requested:
            self.app.call_later(self.app.exit)
