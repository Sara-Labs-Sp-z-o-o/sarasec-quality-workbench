"""Preview coordinator publication using the CLI's summary and destination contracts."""

from __future__ import annotations

import asyncio

from rich.syntax import Syntax
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Header, Input, Label, Static

from sarasec.findings.models import RunRecord
from sarasec.remote.client import SyncError, endpoint
from sarasec.remote.summary import RunSummary, SummaryError, summarize
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.request_preview import render_request_summary


class CoordinatorPreviewScreen(Screen[None]):
    AUTO_FOCUS = "#coordinator-origin"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("down", "focus_report", show=False, priority=True),
        Binding("up", "focus_origin", show=False, priority=True),
        Binding("v", "toggle_view", "JSON / summary"),
    ]
    CSS = """
    #coordinator-content { height: 1fr; padding: 0 1; }
    #coordinator-content Static { height: auto; }
    """

    def __init__(self, record: RunRecord) -> None:
        super().__init__()
        self.record = record
        self.summary: RunSummary | None = None
        self.show_json = False

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="coordinator-content"):
            yield Static(Text("COORDINATOR PREVIEW", style="bold cyan"), markup=False)
            yield Static("Preview only · no publication sent", markup=False)
            yield Label("Coordinator HTTPS origin")
            yield Input(
                placeholder="https://coordinator.example",
                max_length=300,
                restrict=r"[ -~]*",
                id="coordinator-origin",
            )
            yield Static("Enter validates the origin · Tab moves between fields", markup=False)
            yield Static(id="coordinator-destination", markup=False)
            yield Static("Checking the stored run…", id="coordinator-summary", markup=False)
        yield ShortcutFooter(include_app_navigation=False, include_palette=True)

    def on_mount(self) -> None:
        self._prepare_summary()

    @work
    async def _prepare_summary(self) -> None:
        summary_widget = self.query_one("#coordinator-summary", Static)
        try:
            self.summary = await asyncio.to_thread(summarize, self.record)
        except SummaryError as exc:
            summary_widget.update(f"Cannot publish this run. {exc}")
        else:
            self._show_summary()
            self.refresh_bindings()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in {"focus_origin", "focus_report", "toggle_view"}:
            field = next(iter(self.query("#coordinator-origin").results(Input)), None)
            if field is None:
                return False
            if action == "focus_report":
                return field.has_focus
            if action == "focus_origin":
                return isinstance(self.focused, VerticalScroll) and self.focused.scroll_y == 0
            return self.summary is not None and not field.has_focus
        return True

    def action_focus_origin(self) -> None:
        self.query_one("#coordinator-origin", Input).focus()

    def action_focus_report(self) -> None:
        self.query_one("#coordinator-content", VerticalScroll).focus()

    def _show_summary(self) -> None:
        summary = self.summary
        if summary is None:
            return
        widget = self.query_one("#coordinator-summary", Static)
        if self.show_json:
            widget.update(Syntax(summary.model_dump_json(indent=2), "json", word_wrap=True))
        else:
            widget.update(
                render_request_summary(
                    (
                        ("Target", summary.target_id),
                        ("Repository", summary.repository),
                        ("Run", summary.run_id),
                        ("Head", summary.head_sha or "not recorded"),
                        ("Status", summary.status.value),
                        ("Checks", summary.module_count),
                        ("Findings", summary.finding_count),
                        ("Report digest", summary.report_digest),
                        ("Data scope", "Run metadata and counts only"),
                    )
                )
            )

    def action_toggle_view(self) -> None:
        self.show_json = not self.show_json
        self._show_summary()
        self.query_one("#coordinator-content", VerticalScroll).scroll_home(animate=False)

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
            self.action_focus_report()

    def action_back(self) -> None:
        self.app.pop_screen()
