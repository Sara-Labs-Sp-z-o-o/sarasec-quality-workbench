"""Draft a fingerprint-scoped waiver for policy owner review."""

from __future__ import annotations

import re
from datetime import UTC, date, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import yaml
from pydantic import ValidationError
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.screen import Screen
from textual.widgets import Button, Header, Input, Label, Static

from sarasec.config.schema import PLUGIN_CHECK_ID, Waiver
from sarasec.core.modules import MODULES_BY_KEY
from sarasec.core.text import safe_text
from sarasec.findings.export import ExportError
from sarasec.findings.models import BaselineRelation, Finding, RunRecord
from sarasec.tui.export import ExportFormScroll, write_text_export
from sarasec.tui.footer import ShortcutFooter

DEFAULT_WAIVER_FILENAME = "sarasec-waiver-proposal.yaml"


def _can_cover_occurrences(replaced: bool | None, relation: BaselineRelation) -> bool:
    if replaced is not None:
        return not replaced
    # Older verdicts lack a structured distinction between changed severity/count and
    # replaced occurrences. A fingerprint waiver cannot cover replacements.
    return relation in {BaselineRelation.NEW, BaselineRelation.EXISTING}


def can_propose_waiver(module: str, finding: Finding, record: RunRecord) -> bool:
    return (
        (module in MODULES_BY_KEY or PLUGIN_CHECK_ID.fullmatch(module) is not None)
        and re.fullmatch(r"[0-9a-f]{64}", finding.fingerprint) is not None
        and record.verdict is not None
        and any(
            (entry.module, entry.finding_id, entry.fingerprint)
            == (module, finding.finding_id, finding.fingerprint)
            and _can_cover_occurrences(entry.occurrences_replaced, entry.relation)
            for entry in record.verdict.blocking
        )
    )


class WaiverProposalScreen(Screen[None]):
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("down", "next_field", show=False, priority=True),
        Binding("up", "previous_field", show=False, priority=True),
    ]
    AUTO_FOCUS = "#waiver-reason"
    CSS = """
    #waiver-content { height: 1fr; padding: 0 1; }
    #waiver-content Static { height: auto; }
    #waiver-actions { height: auto; }
    #waiver-save { margin-left: 1; }
    """

    def __init__(self, module: str, finding: Finding) -> None:
        super().__init__()
        self.module = module
        self.finding = finding
        self.created = datetime.now(UTC).date()
        self.previewed: str | None = None

    def compose(self) -> ComposeResult:
        yield Header()
        with ExportFormScroll(id="waiver-content"):
            yield Static(
                f"WAIVER PROPOSAL · {safe_text(self.module)} · {safe_text(self.finding.rule_id)}"
                f" · {self.finding.occurrence_count} occurrence(s)",
                markup=False,
            )
            yield Static("Export a YAML proposal for the policy owner to review.", markup=False)
            yield Label("Reason")
            yield Input(id="waiver-reason", max_length=500)
            yield Label("Proposed approver")
            yield Input(id="waiver-approver", max_length=100)
            yield Label("Expiry (YYYY-MM-DD)")
            yield Input(
                value=(self.created + timedelta(days=30)).isoformat(),
                id="waiver-expiry",
                max_length=10,
            )
            yield Label("Destination file or existing folder")
            yield Input(value=DEFAULT_WAIVER_FILENAME, id="waiver-destination")
            with Horizontal(id="waiver-actions"):
                yield Button("Preview", id="waiver-preview")
                yield Button("Save proposal", id="waiver-save", disabled=True)
            yield Static(id="waiver-status", markup=False)
            yield Static(id="waiver-yaml", markup=False)
        yield ShortcutFooter()

    def _proposal(self) -> str:
        expiry = self.query_one("#waiver-expiry", Input).value
        try:
            if len(expiry) != 10 or expiry[4] != "-" or expiry[7] != "-":
                raise ValueError
            expires = date.fromisoformat(expiry)
        except ValueError as exc:
            raise ValueError("Enter an expiry in YYYY-MM-DD format.") from exc
        scope = sha256(f"{self.module}:{self.finding.fingerprint}".encode()).hexdigest()
        waiver = Waiver(
            id=f"waiver-{scope[:24]}",
            module=self.module,
            fingerprint=self.finding.fingerprint,
            occurrences=self.finding.occurrence_count,
            reason=self.query_one("#waiver-reason", Input).value.strip(),
            approver=self.query_one("#waiver-approver", Input).value.strip(),
            created=self.created,
            expires=expires,
        )
        return yaml.safe_dump(
            {"waivers": [waiver.model_dump(mode="json", exclude_none=True)]},
            sort_keys=False,
            allow_unicode=True,
        )

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "waiver-destination" or self.previewed is None:
            return
        self.previewed = None
        self.query_one("#waiver-save", Button).disabled = True
        self.query_one("#waiver-yaml", Static).update("")
        self.query_one("#waiver-status", Static).update("Preview the updated proposal.")

    def action_next_field(self) -> None:
        self.focus_next()

    def action_previous_field(self) -> None:
        self.focus_previous()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self.focus_next()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        status = self.query_one("#waiver-status", Static)
        try:
            content = self._proposal()
        except ValidationError as exc:
            problem = exc.errors(include_input=False)[0]
            field = ".".join(map(str, problem["loc"]))
            prefix = f"{field} — " if field else ""
            status.update(safe_text(prefix + problem["msg"]))
        except ValueError as exc:
            status.update(safe_text(str(exc)))
        else:
            if event.button.id == "waiver-preview":
                self.previewed = content
                self.query_one("#waiver-yaml", Static).update(content)
                self.query_one("#waiver-save", Button).disabled = False
                status.update("Review the proposed waiver and save it for approval.")
            elif event.button.id == "waiver-save" and content == self.previewed:
                self._save(content)
        status.scroll_visible(animate=False)

    def _save(self, content: str) -> None:
        status = self.query_one("#waiver-status", Static)
        field = self.query_one("#waiver-destination", Input)
        if not field.value.strip():
            status.update("Enter a destination file.")
            field.focus()
            return
        try:
            destination = Path(field.value.strip()).expanduser().absolute()
            saved = write_text_export(content, destination, DEFAULT_WAIVER_FILENAME)
        except FileExistsError:
            status.update("That destination already exists. Choose a new filename.")
        except (ExportError, OSError, RuntimeError, ValueError) as exc:
            status.update(f"Could not save proposal. {safe_text(str(exc))}")
        else:
            status.update(f"Saved proposal to {safe_text(str(saved))}")

    def action_back(self) -> None:
        self.app.pop_screen()
