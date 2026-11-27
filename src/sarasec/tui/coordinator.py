"""Preview coordinator publication using the CLI's summary and destination contracts."""

from __future__ import annotations

import asyncio

from rich.syntax import Syntax
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Header, Input, Label, Static

from sarasec.findings.models import RunRecord
from sarasec.remote.client import SyncError, endpoint
from sarasec.remote.summary import SummaryError, summarize
from sarasec.tui.footer import ShortcutFooter


class CoordinatorPreviewScreen(Screen[None]):
    AUTO_FOCUS = "#coordinator-origin"
    BINDINGS = [Binding("escape", "back", "Back")]
    CSS = """
    #coordinator-content { height: 1fr; padding: 0 1; }
    #coordinator-content Static { height: auto; }
    """

    def __init__(self, record: RunRecord) -> None:
        super().__init__()
        self.record = record

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="coordinator-content"):
            yield Static("Coordinator summary preview")
            yield Label("Coordinator HTTPS origin")
            yield Input(
                placeholder="https://coordinator.example · Enter to validate",
                max_length=300,
                restrict=r"[ -~]*",
                id="coordinator-origin",
            )
            yield Static(id="coordinator-destination", markup=False)
            yield Static("Checking the stored run…", id="coordinator-summary", markup=False)
        yield ShortcutFooter()

    def on_mount(self) -> None:
        self._prepare_summary()

    @work
    async def _prepare_summary(self) -> None:
        summary_widget = self.query_one("#coordinator-summary", Static)
        try:
            summary = await asyncio.to_thread(summarize, self.record)
        except SummaryError as exc:
            summary_widget.update(f"Cannot publish this run. {exc}")
        else:
            summary_widget.update(Syntax(summary.model_dump_json(indent=2), "json", word_wrap=True))

    def on_input_changed(self, event: Input.Changed) -> None:
        self.query_one("#coordinator-destination", Static).update("")

    def on_input_submitted(self, event: Input.Submitted) -> None:
        status = self.query_one("#coordinator-destination", Static)
        try:
            destination = endpoint(event.value, allow_loopback_http=False)
        except SyncError:
            status.update("Enter an HTTPS origin without a path, query or credentials.")
        else:
            status.update(f"Destination: {destination.origin} · format checked offline")

    def action_back(self) -> None:
        self.app.pop_screen()
