"""Read-only navigation of stored runs and findings."""

from __future__ import annotations

import sqlite3
from itertools import islice

from pydantic import ValidationError
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Footer, Header, Label, ListItem, ListView, Static

from sarasec.core.store import Store, StoreError
from sarasec.core.text import safe_text
from sarasec.findings.models import Finding, RunRecord
from sarasec.findings.redaction import redact


def clean(value: object) -> str:
    """Stored fields and error messages are untrusted terminal input."""
    return safe_text(redact(str(value), 1000))


def location(finding: Finding) -> str:
    path = clean(finding.path)
    return f"{path}:{finding.span.line_start}" if finding.span else path


class HistoryScreen(Screen[None]):
    """Browse recent runs for one target without changing the run store."""

    BINDINGS = [Binding("escape", "back", "Back"), Binding("q", "back", "Back")]
    CSS = """
    #history-content { height: 1fr; padding: 0 1; }
    #history-title, #history-status { height: auto; }
    #history-list { height: 1fr; min-height: 3; border: solid $primary; }
    """

    def __init__(self, store: Store, target_id: str) -> None:
        super().__init__()
        self.store = store
        self.target_id = target_id
        self.run_ids: list[str] = []

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="history-content"):
            yield Static(
                f"RUN HISTORY · {clean(self.target_id)}\n"
                "Most recent 20 runs · Enter: inspect · Esc: back",
                id="history-title",
                markup=False,
            )
            yield Static("Loading runs…", id="history-status", markup=False)
            yield ListView(id="history-list")
        yield Footer()

    async def on_mount(self) -> None:
        status = self.query_one("#history-status", Static)
        try:
            rows = self.store.list_runs(target_id=self.target_id, limit=20)
        except (StoreError, sqlite3.Error, OSError) as exc:
            status.update(f"Cannot load runs: {clean(exc)}")
            return
        if not rows:
            status.update("No stored runs for this target yet.")
            return
        status.update("Select a run to inspect its stored results.")
        listing = self.query_one("#history-list", ListView)
        for run_id, _target_id, state, started in rows:
            self.run_ids.append(run_id)
            await listing.append(
                ListItem(
                    Label(f"{clean(started)}  |  {clean(state)}  |  {clean(run_id)}", markup=False)
                )
            )
        listing.index = 0
        listing.focus()

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        index = event.list_view.index
        if index is None or index >= len(self.run_ids):
            return
        try:
            record = self.store.get_run(self.run_ids[index])
        except (StoreError, sqlite3.Error, OSError, ValidationError, ValueError) as exc:
            self.query_one("#history-status", Static).update(f"Cannot open run: {clean(exc)}")
            return
        if record is None:
            self.query_one("#history-status", Static).update(
                "This run has no completed report (it may still be running or was interrupted)."
            )
            return
        if record.target_id != self.target_id:
            self.query_one("#history-status", Static).update("Run target does not match selection.")
            return
        self.app.push_screen(ResultsScreen(record))

    def action_back(self) -> None:
        self.app.pop_screen()


class ResultsScreen(Screen[None]):
    """Show recorded module outcomes and open individual findings."""

    BINDINGS = [Binding("escape", "back", "Back"), Binding("q", "back", "Back")]
    CSS = """
    #results-content { height: 1fr; padding: 0 1; }
    #results-summary, #results-modules, #findings-heading { height: auto; }
    #findings-list { height: 10; min-height: 3; border: solid $primary; }
    """

    def __init__(self, record: RunRecord) -> None:
        super().__init__()
        self.record = record
        self.finding_count = sum(len(module.findings) for module in record.modules)
        self.findings = list(
            islice(((module.key, f) for module in record.modules for f in module.findings), 200)
        )

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="results-content"):
            verdict = self.record.verdict
            policy = (
                f"{clean(verdict.status.value)} (exit {verdict.exit_code})"
                if verdict is not None
                else "not evaluated"
            )
            yield Static(
                f"RUN RESULTS · {clean(self.record.target_id)}\n"
                f"Run: {clean(self.record.run_id)}  |  Profile: {clean(self.record.profile)}\n"
                f"Recorded status: {clean(self.record.status.value)}  |  Policy: {policy}\n"
                f"Started: {clean(self.record.started_at)}  |  Findings: {self.finding_count}\n"
                "Stored results · Tab: findings · Enter: inspect · Esc: back",
                id="results-summary",
                markup=False,
            )
            lines = ["\nMODULE RESULTS"]
            for module in self.record.modules:
                reason = f" — {clean(module.reason)}" if module.reason else ""
                coverage = (
                    f" · analyzed {module.coverage.analyzed} {clean(module.coverage.unit)}"
                    if module.coverage
                    else " · coverage not reported"
                )
                lines.append(
                    f"{clean(module.key)}  |  {clean(module.status.value)}  |  "
                    f"{len(module.findings)} finding(s){coverage}{reason}"
                )
            if not self.record.modules:
                lines.append("No module results were recorded.")
            yield Static("\n".join(lines), id="results-modules", markup=False)
            yield Static(
                (
                    f"\nFINDINGS · showing first {len(self.findings)} of {self.finding_count}"
                    if self.finding_count > len(self.findings)
                    else "\nFINDINGS"
                )
                if self.findings
                else "\nNo findings recorded. Check module statuses and coverage above.",
                id="findings-heading",
                markup=False,
            )
            yield ListView(id="findings-list")
        yield Footer()

    async def on_mount(self) -> None:
        listing = self.query_one("#findings-list", ListView)
        if not self.findings:
            listing.display = False
            self.query_one("#results-content", VerticalScroll).focus()
            return
        items: list[ListItem] = []
        for _module, finding in self.findings:
            line = Text()
            color = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}.get(
                finding.severity.value, "dim"
            )
            line.append(clean(finding.severity.value).upper(), style=color)
            line.append(
                f"  |  {clean(finding.baseline_relation.value)}  |  "
                f"{clean(finding.rule_id)}  |  {location(finding)}  |  {clean(finding.message)}"
            )
            items.append(ListItem(Label(line, markup=False)))
        await listing.extend(items)
        listing.index = 0
        # The summary and module results remain visible first; Tab reaches the findings.
        self.query_one("#results-content", VerticalScroll).focus()

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        index = event.list_view.index
        if index is not None and index < len(self.findings):
            module, finding = self.findings[index]
            self.app.push_screen(FindingScreen(module, finding))

    def action_back(self) -> None:
        self.app.pop_screen()


class FindingScreen(Screen[None]):
    BINDINGS = [Binding("escape", "back", "Back"), Binding("q", "back", "Back")]
    CSS = """
    #finding-content { height: 1fr; padding: 0 1; }
    #finding-detail { height: auto; }
    """

    def __init__(self, module: str, finding: Finding) -> None:
        super().__init__()
        self.module = module
        self.finding = finding

    def compose(self) -> ComposeResult:
        f = self.finding
        yield Header()
        with VerticalScroll(id="finding-content"):
            yield Static(
                f"FINDING · {clean(f.rule_id)}\n\n"
                f"Severity: {clean(f.severity.value)}  |  Confidence: {clean(f.confidence.value)}\n"
                f"Baseline: {clean(f.baseline_relation.value)}  |  "
                f"Verification: {clean(f.verification_status.value)}\n"
                f"Module: {clean(self.module)}  |  Engine: {clean(f.engine)} "
                f"{clean(f.engine_version or 'unknown')}\n"
                f"Location: {location(f)}  |  Occurrences: {f.occurrence_count}\n\n"
                f"MESSAGE\n{clean(f.message)}\n\n"
                f"EVIDENCE\n{clean(f.evidence_excerpt or 'Not provided')}\n\n"
                f"REMEDIATION\n{clean(f.remediation_guidance or 'Not provided')}\n\n"
                f"Finding ID: {clean(f.finding_id)}\nFingerprint: {clean(f.fingerprint)}\n\n"
                "Read-only · Esc: back",
                id="finding-detail",
                markup=False,
            )
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#finding-content", VerticalScroll).focus()

    def action_back(self) -> None:
        self.app.pop_screen()
