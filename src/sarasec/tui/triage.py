"""Record and inspect expiring local decisions about a stored finding."""

from __future__ import annotations

import sqlite3
from datetime import UTC, date, datetime, timedelta

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Button, Footer, Header, Input, Label, Select, Static

from sarasec.core.store import Store, StoreError, TriageAction
from sarasec.core.text import safe_text
from sarasec.findings.models import Finding
from sarasec.tui.export import ExportFormScroll
from sarasec.tui.inputs import PrintableInput


class TriageScreen(Screen[None]):
    AUTO_FOCUS = "#triage-action"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("down", "next_field", show=False, priority=True),
        Binding("up", "previous_field", show=False, priority=True),
    ]
    CSS = """
    #triage-content { height: 1fr; padding: 0 1; }
    #triage-content Static { height: auto; }
    """

    def __init__(self, store: Store, run_id: str, module: str, finding: Finding) -> None:
        super().__init__()
        self.store = store
        self.subject = (run_id, module, finding.finding_id, finding.fingerprint)
        self.rule_id = finding.rule_id

    def compose(self) -> ComposeResult:
        yield Header()
        with ExportFormScroll(id="triage-content"):
            yield Static(f"Local finding triage · {safe_text(self.rule_id)}", markup=False)
            yield Label("Action")
            yield Select(
                [("Acknowledge", TriageAction.ACKNOWLEDGED), ("Assign", TriageAction.ASSIGNED)],
                value=TriageAction.ACKNOWLEDGED,
                allow_blank=False,
                id="triage-action",
            )
            yield Label("Owner")
            yield PrintableInput(id="triage-owner", max_length=100)
            yield Label("Reason")
            yield PrintableInput(id="triage-reason", max_length=500)
            yield Label("Expiry (YYYY-MM-DD, UTC)")
            yield PrintableInput(
                value=(datetime.now(UTC).date() + timedelta(days=30)).isoformat(),
                id="triage-expiry",
                max_length=10,
            )
            yield Button("Record decision", id="triage-save")
            yield Static(id="triage-status", markup=False)
            yield Static(id="triage-history", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self._show_history()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        return not any(select.expanded for select in self.query(Select))

    def action_next_field(self) -> None:
        self.focus_next()

    def action_previous_field(self) -> None:
        self.focus_previous()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self.focus_next()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        action = self.query_one("#triage-action", Select).value
        if not isinstance(action, TriageAction):
            return
        status = self.query_one("#triage-status", Static)
        try:
            value = self.query_one("#triage-expiry", Input).value
            expiry = date.fromisoformat(value)
            if expiry.isoformat() != value:
                raise ValueError("Enter an expiry in YYYY-MM-DD format.")
            self.store.add_finding_triage(
                *self.subject,
                action,
                owner=self.query_one("#triage-owner", Input).value,
                reason=self.query_one("#triage-reason", Input).value,
                expires_on=expiry,
            )
        except (ValueError, OSError, sqlite3.Error, StoreError) as exc:
            status.update(safe_text(str(exc)))
        else:
            status.update("Decision recorded.")
            self._show_history()
        status.scroll_visible(animate=False)

    def _show_history(self) -> None:
        history = self.query_one("#triage-history", Static)
        try:
            records = self.store.list_finding_triage(*self.subject)
        except (OSError, sqlite3.Error, StoreError):
            history.update("Unable to read local decisions.")
            return
        today = datetime.now(UTC).date().isoformat()
        rows = ["Recent decisions"] if records else ["No local decisions recorded."]
        for record in records:
            expired = " · expired" if record.expires_on < today else ""
            rows.append(
                safe_text(
                    f"{record.recorded_at} · {record.action} · {record.owner}"
                    f" · expires {record.expires_on}{expired}"
                )
            )
            rows.append(safe_text(record.reason))
        history.update("\n".join(rows))

    def action_back(self) -> None:
        self.app.pop_screen()
