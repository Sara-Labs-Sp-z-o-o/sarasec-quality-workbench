"""Record and inspect expiring local decisions about a stored finding."""

from __future__ import annotations

import asyncio
import os
import sqlite3
from datetime import UTC, date, datetime, timedelta

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Button, Header, Input, Label, Select, Static

from sarasec.core.store import Store, StoreError, TriageAction
from sarasec.core.text import safe_text
from sarasec.findings.models import Finding, RunRecord
from sarasec.tui.export import ExportFormScroll
from sarasec.tui.footer import ShortcutFooter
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

    def __init__(self, store: Store, report: RunRecord, module: str, finding: Finding) -> None:
        super().__init__()
        self.store = store
        self.subject = (report, module, finding.finding_id, finding.fingerprint)
        self.saving = False
        self.quit_requested = False
        self.rule_id = finding.rule_id
        configured_owner = os.environ.get("SARASEC_TRIAGE_OWNER", "").strip()
        default_owner = (
            configured_owner
            if len(configured_owner) <= 100 and configured_owner.isprintable()
            else ""
        )
        self.owner_action = TriageAction.ACKNOWLEDGED
        self.owner_drafts = {TriageAction.ACKNOWLEDGED: default_owner, TriageAction.ASSIGNED: ""}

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
            yield PrintableInput(
                value=self.owner_drafts[self.owner_action], id="triage-owner", max_length=100
            )
            yield Label("Reason")
            yield PrintableInput(id="triage-reason", max_length=500)
            yield Label("Expiry (YYYY-MM-DD, UTC)")
            yield PrintableInput(
                value=(datetime.now(UTC).date() + timedelta(days=30)).isoformat(),
                id="triage-expiry",
                max_length=10,
            )
            yield Button("Record decision", id="triage-save", disabled=True)
            yield Static(id="triage-status", markup=False)
            yield Static(id="triage-history", markup=False)
        yield ShortcutFooter()

    def on_mount(self) -> None:
        self._load_history()

    @work
    async def _load_history(self) -> None:
        self.query_one("#triage-history", Static).update("Loading local decisions…")
        await self._show_history()
        self.query_one("#triage-save", Button).disabled = False

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        return not self.saving and not any(select.expanded for select in self.query(Select))

    def defer_quit(self) -> bool:
        if not self.saving:
            return False
        self.quit_requested = True
        self.query_one("#triage-status", Static).update("Finishing the decision before quitting…")
        return True

    def action_next_field(self) -> None:
        self.focus_next()

    def action_previous_field(self) -> None:
        self.focus_previous()

    def on_select_changed(self, event: Select.Changed) -> None:
        action = event.value
        if not isinstance(action, TriageAction) or action == self.owner_action:
            return
        owner = self.query_one("#triage-owner", Input)
        self.owner_drafts[self.owner_action] = owner.value
        self.owner_action = action
        owner.value = self.owner_drafts[action]

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self.focus_next()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "triage-save" or event.button.disabled or self.saving:
            return
        action = self.query_one("#triage-action", Select).value
        if not isinstance(action, TriageAction):
            return
        status = self.query_one("#triage-status", Static)
        value = self.query_one("#triage-expiry", Input).value
        try:
            expiry = date.fromisoformat(value)
            if expiry.isoformat() != value:
                raise ValueError
        except ValueError:
            status.update("Enter an expiry in YYYY-MM-DD format.")
            status.scroll_visible(animate=False)
            return
        owner = self.query_one("#triage-owner", Input).value
        reason = self.query_one("#triage-reason", Input).value
        self.saving = True
        event.button.disabled = True
        self.refresh_bindings()
        status.update("Recording decision…")
        status.scroll_visible(animate=False)
        self._record(action, owner, reason, expiry)

    @work
    async def _record(self, action: TriageAction, owner: str, reason: str, expiry: date) -> None:
        status = self.query_one("#triage-status", Static)
        try:
            await asyncio.to_thread(
                self.store.add_finding_triage,
                *self.subject,
                action,
                owner=owner,
                reason=reason,
                expires_on=expiry,
            )
        except (ValueError, OSError, sqlite3.Error, StoreError) as exc:
            status.update(safe_text(str(exc)))
        else:
            status.update("Decision recorded.")
            if not self.quit_requested:
                await self._show_history()
        finally:
            self.saving = False
            if self.quit_requested:
                self.app.call_later(self.app.exit)
            else:
                self.query_one("#triage-save", Button).disabled = False
                self.refresh_bindings()
                status.scroll_visible(animate=False)

    async def _show_history(self) -> None:
        history = self.query_one("#triage-history", Static)
        try:
            records = await asyncio.to_thread(self.store.list_finding_triage, *self.subject)
        except StoreError as exc:
            history.update(safe_text(str(exc)))
            return
        except (OSError, ValueError, sqlite3.Error):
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
