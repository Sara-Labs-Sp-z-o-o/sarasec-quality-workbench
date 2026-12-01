"""Read-only summary of the most recent recorded attempt for a target."""

from __future__ import annotations

import asyncio
import sqlite3

from rich.console import Group
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Header, Static

from sarasec.core.modules import Mode
from sarasec.core.store import Store, StoreError
from sarasec.findings.models import RunRecord
from sarasec.tui.findings import ResultsScreen, clean, render_modules, status_style
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.models import Target


def read_latest_attempt(
    store: Store, target_id: str, repository: str
) -> tuple[RunRecord | None, Text]:
    """Read the latest attempt for this target and validate its stored report."""
    rows = store.list_runs(target_id=target_id, limit=2)
    if not rows:
        return None, Text("No runs recorded for this target.", style="dim")
    run_id, stored_target, state, started_at = rows[0]
    if len(rows) > 1 and rows[1][3] == started_at:
        return None, Text(
            "Multiple runs share the latest start time. Press H to choose a run in History.",
            style="yellow",
        )
    if stored_target != target_id:
        raise StoreError("The run entry belongs to a different target.")
    record = store.get_run(run_id)
    if record is None:
        latest = Text()
        latest.append("LATEST RUN ENTRY\n", style="bold cyan")
        latest.append(clean(state), style=status_style(state))
        latest.append(" · No stored report is available. Press H to inspect earlier runs.")
        return None, latest
    if record.target_id != target_id or record.repository != repository:
        raise StoreError("The stored report belongs to a different target or repository.")
    if (record.run_id, record.started_at, record.status.value) != (run_id, started_at, state):
        raise StoreError("The run changed while loading. Refresh to read it again.")
    return record, Text()


def _report_summary(record: RunRecord) -> Group:
    report = Text(overflow="fold")
    report.append("LATEST STORED RUN\n", style="bold cyan")
    report.append("Run status  ", style="bold")
    report.append(clean(record.status.value), style=status_style(record.status.value))
    report.append(f"  ·  {clean(record.profile)} / {clean(record.context)}\n")
    report.append(f"Run  {clean(record.run_id)}\n")
    report.append(f"Finished  {clean(record.finished_at)}\n")
    report.append(f"Declared head  {clean(record.head_sha or 'not recorded')}\n")
    checkout = record.checkout
    if checkout is not None:
        report.append(f"Observed head before  {clean(checkout.observed_head or 'not recorded')}\n")
        report.append(f"Observed head after  {clean(checkout.head_after or 'not recorded')}\n")
        match checkout.revision_matches:
            case True:
                revision_match = "yes"
            case False:
                revision_match = "no"
            case None:
                revision_match = "unknown"
        report.append(f"Declared head matches pre-run HEAD  {revision_match}\n")
        report.append(
            f"Checkout  {clean(checkout.state_before)} before · "
            f"{clean(checkout.state_after)} after\n"
        )
    else:
        report.append("Checkout observations  not recorded\n", style="dim")

    report.append("\nPolicy  ", style="bold")
    verdict = record.verdict
    if verdict is None:
        report.append("not evaluated\n")
    else:
        report.append(clean(verdict.status.value), style=status_style(verdict.status.value))
        report.append(f"  ·  {len(verdict.blocking)} blocking · {len(verdict.waived)} waived\n")

    advisory = sum(
        len(module.findings) for module in record.modules if module.mode == Mode.ADVISORY
    )
    checks = len(record.findings) - advisory
    report.append(f"Findings  Checks {checks} · Advisory {advisory}\n\n")
    return Group(report, render_modules(record.modules))


class TargetOverviewScreen(Screen[None]):
    AUTO_FOCUS = "#overview-content"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("enter", "open_results", "Results"),
        Binding("f5", "reload", "Refresh"),
    ]
    CSS = """
    #overview-content { height: 1fr; padding: 0 1; }
    #overview-content Static { height: auto; }
    #overview-target { margin-bottom: 1; }
    """

    def __init__(self, store: Store, target: Target) -> None:
        super().__init__()
        self.store = store
        self.target = target
        self.record: RunRecord | None = None

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="overview-content"):
            target = Text(overflow="fold")
            target.append(f"TARGET OVERVIEW  {clean(self.target.id)}\n", style="bold cyan")
            target.append(f"Repository  {clean(self.target.repository)}\n")
            target.append(f"Manifest  {clean(self.target.manifest_path)}\n")
            if self.target.error:
                target.append(f"Manifest invalid  {clean(self.target.error)}", style="red")
            yield Static(target, id="overview-target", markup=False)
            yield Static("Loading latest run…", id="overview-run", markup=False)
        yield ShortcutFooter(include_app_navigation=False)

    def on_mount(self) -> None:
        self.action_reload()

    @work(exclusive=True)
    async def action_reload(self) -> None:
        self.record = None
        self.refresh_bindings()
        details = self.query_one("#overview-run", Static)
        details.update("Loading latest run…")
        try:
            self.record, message = await asyncio.to_thread(
                read_latest_attempt, self.store, self.target.id, self.target.repository
            )
        except (StoreError, OSError, sqlite3.Error, ValueError) as exc:
            details.update(Text(f"Cannot load latest run: {clean(exc)}", style="red"))
        else:
            details.update(_report_summary(self.record) if self.record else message)
        self.refresh_bindings()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        return self.record is not None if action == "open_results" else True

    def action_open_results(self) -> None:
        if self.record is not None:
            self.app.push_screen(ResultsScreen(self.record, store=self.store))

    def action_back(self) -> None:
        self.app.pop_screen()
