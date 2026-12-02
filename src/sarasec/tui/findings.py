"""Read-only navigation of stored runs and findings."""

from __future__ import annotations

import sqlite3
from collections import Counter

from pydantic import ValidationError
from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.events import Resize
from textual.screen import Screen
from textual.widgets import Header, Input, Label, ListItem, ListView, Static

from sarasec.core.modules import Mode
from sarasec.core.store import Store, StoreError
from sarasec.core.text import safe_text
from sarasec.findings.models import BaselineRelation, Finding, ModuleResult, RunRecord, Severity
from sarasec.findings.normalizer import normalize_path
from sarasec.findings.query import FindingQuery
from sarasec.findings.redaction import REDACTED, redact
from sarasec.tui.coordinator import CoordinatorPreviewScreen
from sarasec.tui.export import ExportScreen
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.source_preview import SourcePreviewScreen, preview_revision
from sarasec.tui.tables import (
    COMPACT_TABLE_WIDTH,
    ResponsiveTable,
    report_table,
    table_grid,
    table_headings,
    table_row,
)
from sarasec.tui.triage import TriageScreen
from sarasec.tui.waivers import WaiverProposalScreen, can_propose_waiver


def clean(value: object) -> str:
    """Stored fields and error messages are untrusted terminal input."""
    return safe_text(redact(str(value), 1000, legacy_authorization=True))


def status_style(status: str) -> str:
    if status == "passed":
        return "green"
    if status in {"error", "policy_failed", "failed_to_start"}:
        return "bold red"
    if status in {"incomplete", "findings", "cancelled"}:
        return "yellow"
    return "dim"


def render_modules(modules: tuple[ModuleResult, ...]) -> Group:
    """Use one module report on the run and stored Results screens."""
    heading = Text("MODULE RESULTS", style="bold cyan")
    if not modules:
        return Group(heading, Text("No module results were recorded."))

    def build(compact: bool) -> Table:
        table = report_table()
        table.add_column("Check", ratio=4, overflow="fold")
        if compact:
            table.add_column("Outcome", ratio=6, overflow="fold")
        else:
            table.add_column("Status", ratio=2, min_width=14, overflow="fold")
            table.add_column("Findings", width=8, justify="right")
            table.add_column("Coverage and notes", ratio=4, overflow="fold")
        for module in modules:
            check = Text(clean(module.key), style="bold")
            state = Text(module.status.value, style=status_style(module.status.value))
            coverage = Text(
                f"analyzed {module.coverage.analyzed} {clean(module.coverage.unit)}"
                if module.coverage
                else "not reported"
            )
            if module.note:
                coverage.append(f"\n{clean(module.note)}", style="yellow")
            count = str(len(module.findings))
            if compact:
                outcome = state.copy()
                outcome.append(f" · {count} findings\nCoverage: ")
                outcome.append_text(coverage)
                table.add_row(check, outcome)
            else:
                table.add_row(check, state, count, coverage)
        return table

    return Group(heading, ResponsiveTable(build))


def finding_column_widths(findings: list[tuple[str, Finding]]) -> tuple[int, int, int, int]:
    """Use the same column widths for every finding on a page."""
    severity = max(8, *(Text(f.severity.value).cell_len for _, f in findings))
    relation = max(8, *(Text(f.baseline_relation.value).cell_len for _, f in findings))
    rule = min(14, max(4, *(Text(clean(f.rule_id)).cell_len for _, f in findings)))
    path = min(24, max(8, *(Text(location(f)).cell_len for _, f in findings)))
    return severity, relation, rule, path


def finding_table(widths: tuple[int, int, int, int], *cells: Text) -> Table:
    """Keep cells aligned and wrap long rule IDs and paths without dropping data."""
    table = table_grid()
    for width in widths:
        table.add_column(width=width, overflow="fold")
    table.add_column(ratio=1, min_width=8, overflow="fold")
    table.add_row(*cells)
    return table


def _finding_row(widths: tuple[int, int, int, int], cells: tuple[Text, ...]) -> ResponsiveTable:
    def render(compact: bool) -> Table | Text:
        if not compact:
            return finding_table(widths, *cells)
        severity, baseline, rule, path, message = cells
        row = Text(overflow="fold")
        row.append_text(severity)
        row.append(" · ")
        row.append_text(rule)
        row.append(" · ")
        row.append_text(baseline)
        row.append("\n")
        row.append_text(path)
        row.append("\n")
        row.append_text(message)
        return row

    return ResponsiveTable(render)


def clean_block(value: str | None) -> str:
    """Preserve line breaks in evidence without allowing terminal control sequences."""
    if not value:
        return "Not provided"
    scrubbed = redact(value, 4000, legacy_authorization=True)
    return "\n".join(safe_text(line) for line in scrubbed.split("\n"))


def render_finding(module: str, finding: Finding) -> Text:
    """Group finding details with visual hierarchy while keeping text literal."""
    f = finding
    severity_style = {
        "critical": "bold red",
        "high": "bold red",
        "medium": "bold yellow",
        "low": "bold cyan",
        "info": "dim",
    }.get(f.severity.value, "bold")
    text = Text()
    text.append("FINDING  ", style="bold cyan")
    text.append(clean(f.rule_id) + "\n\n", style="bold")
    text.append("SEVERITY  ", style="dim")
    text.append(clean(f.severity.value).upper(), style=severity_style)
    text.append("    CONFIDENCE  ", style="dim")
    text.append(clean(f.confidence.value) + "\n")
    text.append("BASELINE  ", style="dim")
    text.append(clean(f.baseline_relation.value))
    text.append("    VERIFICATION  ", style="dim")
    text.append(clean(f.verification_status.value) + "\n\n")
    text.append("LOCATION  ", style="bold cyan")
    text.append(location(f), style="bold")
    text.append(f"    Occurrences: {f.occurrence_count}\n")
    text.append("MODULE    ", style="dim")
    text.append(f"{clean(module)}  ·  {clean(f.engine)} {clean(f.engine_version or 'unknown')}\n")
    for title, body in (
        ("MESSAGE", f.message),
        ("EVIDENCE", f.evidence_excerpt),
        ("REMEDIATION", f.remediation_guidance),
    ):
        text.append(f"\n{title}\n", style="bold cyan")
        text.append(clean_block(body) + "\n")
    text.append("\nFINDING ID  ", style="dim")
    text.append(clean(f.finding_id) + "\n")
    text.append("FINGERPRINT ", style="dim")
    text.append(clean(f.fingerprint) + "\n\n", style="dim")
    text.append("Esc: back", style="dim")
    return text


def location(finding: Finding) -> str:
    path = clean(finding.path)
    return f"{path}:{finding.span.line_start}" if finding.span else path


class HistoryScreen(Screen[None]):
    """Browse recent runs for one target without changing the run store."""

    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("q", "back", "Back"),
        Binding("enter", "open_run", "Open run", priority=True),
        Binding("b", "pin_reference", "Set reference"),
        Binding("c", "compare_run", "Compare"),
        Binding("left_square_bracket", "previous_history", "Previous page"),
        Binding("right_square_bracket", "next_history", "Next page"),
    ]
    CSS = """
    #history-content { height: 1fr; padding: 0 1; }
    #history-title, #history-status, #history-columns { height: auto; }
    #history-list ListItem { padding: 0; }
    #history-list ListItem Label, #findings-list ListItem Static { width: 1fr; }
    #history-list { height: 1fr; min-height: 3; scrollbar-size-vertical: 1;
                    scrollbar-gutter: stable; }
    #history-columns { padding-right: 1; }
    """

    def __init__(self, store: Store, target_id: str) -> None:
        super().__init__()
        self.store = store
        self.target_id = target_id
        self.run_ids: list[str] = []
        self.reference_id: str | None = None
        self.page_cursors: list[tuple[str, str] | None] = [None]
        self.page = 0
        self.next_cursor: tuple[str, str] | None = None

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="history-content"):
            yield Static(
                f"RUN HISTORY · {clean(self.target_id)}",
                id="history-title",
                markup=False,
            )
            yield Static("Loading runs…", id="history-status", markup=False)
            yield Static(
                table_row((4, 3, 4), *table_headings("Started", "Status", "Run ID")),
                id="history-columns",
            )
            yield ListView(id="history-list")
        yield ShortcutFooter()

    async def on_mount(self) -> None:
        await self._load_page(0)

    async def _load_page(self, page: int) -> None:
        try:
            rows = self.store.list_runs(
                target_id=self.target_id, limit=21, before=self.page_cursors[page]
            )
        except (StoreError, sqlite3.Error, OSError) as exc:
            self._show_status(f"Cannot load runs: {clean(exc)}")
            return
        visible = rows[:20]
        self.page = page
        self.run_ids = [row[0] for row in visible]
        self.next_cursor = (visible[-1][3], visible[-1][0]) if len(rows) > 20 else None
        self._update_title()
        status = self.query_one("#history-status", Static)
        listing = self.query_one("#history-list", ListView)
        await listing.clear()
        self.query_one("#history-columns", Static).display = bool(visible)
        if not visible:
            status.update(
                "No stored runs for this target yet." if page == 0 else "No runs on this page."
            )
            status.display = True
            listing.display = False
        else:
            status.display = False
            listing.display = True
            items = [
                ListItem(
                    Label(
                        table_row(
                            (4, 3, 4),
                            Text(clean(started)),
                            Text(clean(state), style=status_style(state)),
                            Text(clean(run_id)),
                        )
                    )
                )
                for run_id, _target_id, state, started in visible
            ]
            await listing.extend(items)
            listing.index = 0
            listing.focus()
        self.refresh_bindings()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in {"open_run", "pin_reference"}:
            return bool(self.run_ids)
        if action == "compare_run":
            return bool(self.run_ids) and self.reference_id is not None
        if action == "previous_history":
            return self.page > 0
        if action == "next_history":
            return self.next_cursor is not None
        return True

    async def action_previous_history(self) -> None:
        if self.page > 0:
            await self._load_page(self.page - 1)

    async def action_next_history(self) -> None:
        if self.next_cursor is not None:
            self.page_cursors = self.page_cursors[: self.page + 1]
            self.page_cursors.append(self.next_cursor)
            await self._load_page(self.page + 1)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        self._open_run(event.list_view.index)

    def action_open_run(self) -> None:
        self._open_run(self.query_one("#history-list", ListView).index)

    def _show_status(self, message: str) -> None:
        status = self.query_one("#history-status", Static)
        status.update(message)
        status.display = True

    def _update_title(self) -> None:
        title = f"RUN HISTORY · {clean(self.target_id)} · Page {self.page + 1}"
        if self.reference_id is not None:
            title += f"\nReference: {clean(self.reference_id)} · Select another run and press C"
        self.query_one("#history-title", Static).update(title)

    def _selected_run_id(self, index: int | None) -> str | None:
        return self.run_ids[index] if index is not None and 0 <= index < len(self.run_ids) else None

    def _read_run(self, run_id: str) -> RunRecord | None:
        try:
            record = self.store.get_run(run_id)
        except (StoreError, sqlite3.Error, OSError, ValidationError, ValueError) as exc:
            self._show_status(f"Cannot open run: {clean(exc)}")
            return None
        if record is None:
            self._show_status(
                "This run has no completed report (it may still be running or was interrupted)."
            )
            return None
        if record.target_id != self.target_id:
            self._show_status("Run target does not match selection.")
            return None
        if record.run_id != run_id:
            self._show_status("Run ID does not match selection.")
            return None
        return record

    def _open_run(self, index: int | None) -> None:
        run_id = self._selected_run_id(index)
        if run_id is not None and (record := self._read_run(run_id)) is not None:
            self.app.push_screen(ResultsScreen(record, store=self.store))

    def action_pin_reference(self) -> None:
        run_id = self._selected_run_id(self.query_one("#history-list", ListView).index)
        if run_id is None:
            return
        if run_id == self.reference_id:
            self.reference_id = None
        elif self._read_run(run_id) is not None:
            self.reference_id = run_id
        else:
            return
        self.query_one("#history-status", Static).display = False
        self._update_title()
        self.refresh_bindings()

    def action_compare_run(self) -> None:
        run_id = self._selected_run_id(self.query_one("#history-list", ListView).index)
        if self.reference_id is None or run_id is None:
            return
        if self.reference_id == run_id:
            self._show_status("Select a different run to compare with the reference.")
            return
        reference = self._read_run(self.reference_id)
        if reference is None:
            return
        selected = self._read_run(run_id)
        if selected is None:
            return
        if reference.repository != selected.repository:
            self._show_status("The two reports refer to different repositories.")
            return
        self.query_one("#history-status", Static).display = False
        self.app.push_screen(ComparisonScreen(reference, selected, store=self.store))

    def action_back(self) -> None:
        self.app.pop_screen()


class ComparisonScreen(Screen[None]):
    """Compare what two runs recorded, without reevaluating policy."""

    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("enter", "open_selected", "Open selected"),
        Binding("r", "open_reference", "Open reference"),
        Binding("f", "finding_counts", "Finding counts"),
        Binding("d", "change_details", "Change details"),
    ]
    CSS = """
    #comparison-content { height: 1fr; padding: 0 1; }
    #comparison-content Static { height: auto; }
    #compare-overview, #compare-differences { margin-bottom: 1; }
    """

    def __init__(
        self, reference: RunRecord, selected: RunRecord, *, store: Store | None = None
    ) -> None:
        super().__init__()
        self.reference = reference
        self.selected = selected
        self.store = store

    @staticmethod
    def _run_summary(label: str, run: RunRecord) -> Text:
        verdict = run.verdict.status.value if run.verdict else "not evaluated"
        baseline = run.verdict.baseline.state if run.verdict else "not evaluated"
        sha = clean(run.head_sha or "unknown")
        summary = Text(overflow="fold")
        summary.append(f"{label}  {clean(run.run_id)}\n", style="bold")
        summary.append(f"{clean(run.started_at)}\n", style="dim")
        summary.append(f"{clean(run.profile)} · {clean(run.context)}\n")
        summary.append(f"Head: {sha}\n", style="dim")
        summary.append("Run: ")
        summary.append(run.status.value, style=status_style(run.status.value))
        summary.append("   Policy: ")
        summary.append(verdict, style=status_style(verdict))
        summary.append(f"\nFindings: {len(run.findings)}   Baseline: {clean(baseline)}")
        return summary

    @staticmethod
    def _module_summary(module: ModuleResult | None) -> Text:
        if module is None:
            return Text("Not recorded", style="dim")
        status = module.status.value
        summary = Text(status, style=status_style(status))
        summary.append(f" · {len(module.findings)} findings")
        if module.coverage is None:
            summary.append("\nCoverage not reported")
        else:
            summary.append(f"\nAnalyzed: {module.coverage.analyzed} {clean(module.coverage.unit)}")
        return summary

    def _overview(self, *, compact: bool) -> Group | Table:
        reference = self._run_summary("Reference", self.reference)
        selected = self._run_summary("Selected", self.selected)
        if compact:
            return Group(reference, Text(), selected)
        table = table_grid()
        table.add_column(ratio=1, overflow="fold")
        table.add_column(ratio=1, overflow="fold")
        table.add_row(reference, selected)
        return table

    def _differences(self) -> Text:
        changed = [
            label
            for label, value, other in (
                ("profile", self.reference.profile, self.selected.profile),
                ("manifest", self.reference.manifest_digest, self.selected.manifest_digest),
                ("ruleset", self.reference.ruleset_digest, self.selected.ruleset_digest),
                ("policy", self.reference.policy_digest, self.selected.policy_digest),
            )
            if value != other
        ]
        if self.reference.scanner_versions != self.selected.scanner_versions:
            changed.append("scanner versions")
        return Text(f"Changed: {', '.join(changed)}", style="yellow") if changed else Text()

    def _module_table(self, *, compact: bool = False) -> Table:
        table = report_table()
        table.add_column("Check", ratio=3, overflow="fold")
        if compact:
            table.add_column("Recorded outcomes", ratio=5, overflow="fold")
        else:
            table.add_column("Reference", ratio=4, overflow="fold")
            table.add_column("Selected", ratio=4, overflow="fold")
        reference = {module.key: module for module in self.reference.modules}
        selected = {module.key: module for module in self.selected.modules}
        for key in sorted(reference.keys() | selected.keys()):
            before, after = reference.get(key), selected.get(key)
            label = Text(clean(key), style="bold")
            if before is not None and after is not None:
                if (before.engine, before.engine_version, before.plugin) != (
                    after.engine,
                    after.engine_version,
                    after.plugin,
                ):
                    label.append("\nScanner/config changed", style="yellow")
                if before.mode != after.mode:
                    label.append("\nMode changed", style="yellow")
                if (
                    before.coverage
                    and after.coverage
                    and before.coverage.unit != after.coverage.unit
                ):
                    label.append("\nCoverage units differ", style="yellow")
            before_summary = self._module_summary(before)
            after_summary = self._module_summary(after)
            if compact:
                pair = Text("Ref. ", style="bold")
                pair.append_text(before_summary)
                pair.append("\nSelected ", style="bold")
                pair.append_text(after_summary)
                table.add_row(label, pair)
            else:
                table.add_row(label, before_summary, after_summary)
        return table

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="comparison-content"):
            yield Static(Text("COMPARE STORED RUNS", style="bold cyan"))
            yield Static(Text("Recorded outcomes and coverage", style="dim"))
            yield Static(self._overview(compact=True), id="compare-overview")
            differences = self._differences()
            if differences:
                yield Static(differences, id="compare-differences")
            yield Static(Text("CHECK RESULTS", style="bold cyan"))
            if self.reference.modules or self.selected.modules:
                yield Static(self._module_table(compact=True), id="compare-modules")
            else:
                yield Static("Neither report contains check results.", markup=False)
        yield ShortcutFooter()

    def on_mount(self) -> None:
        self.query_one("#comparison-content", VerticalScroll).focus()
        self._layout_for(self.size.width)

    def on_resize(self, event: Resize) -> None:
        self._layout_for(event.size.width)

    def _layout_for(self, width: int) -> None:
        compact = width < COMPACT_TABLE_WIDTH
        for overview in self.query("#compare-overview").results(Static):
            overview.update(self._overview(compact=compact))
        for modules in self.query("#compare-modules").results(Static):
            modules.update(self._module_table(compact=compact))

    def action_change_details(self) -> None:
        self.app.push_screen(ComparisonChangesScreen(self.reference, self.selected))

    def action_open_selected(self) -> None:
        self.app.push_screen(ResultsScreen(self.selected, store=self.store))

    def action_open_reference(self) -> None:
        self.app.push_screen(ResultsScreen(self.reference, store=self.store))

    def action_finding_counts(self) -> None:
        self.app.push_screen(FindingCountsScreen(self.reference, self.selected))

    def action_back(self) -> None:
        self.app.pop_screen()


def _changed_values(entries: tuple[tuple[str, str | None, str | None], ...]) -> Text:
    details = Text(overflow="fold")
    for label, reference, selected in entries:
        if reference == selected:
            continue
        if details:
            details.append("\n\n")
        old = clean(reference) if reference is not None else "not recorded"
        new = clean(selected) if selected is not None else "not recorded"
        details.append(clean(label) + "\n", style="bold")
        details.append(f"  Reference: {old}\n  Selected:  {new}")
    return details


class ComparisonChangesScreen(Screen[None]):
    """Display exact recorded changes with room for versions and digests to wrap."""

    BINDINGS = [Binding("escape", "back", "Back")]
    CSS = """
    #comparison-changes { height: 1fr; padding: 0 1; }
    #compare-change-details { height: auto; }
    """

    def __init__(self, reference: RunRecord, selected: RunRecord) -> None:
        super().__init__()
        self.reference = reference
        self.selected = selected

    def _details(self) -> Text:
        before, after = self.reference, self.selected
        result = Text(overflow="fold")
        result.append("CHANGE DETAILS\n", style="bold cyan")
        result.append(f"Reference: {clean(before.run_id)}\nSelected:  {clean(after.run_id)}")
        configuration = _changed_values(
            (
                ("Profile", before.profile, after.profile),
                ("Manifest digest", before.manifest_digest, after.manifest_digest),
                ("Ruleset digest", before.ruleset_digest, after.ruleset_digest),
                ("Policy digest", before.policy_digest, after.policy_digest),
            )
        )
        scanners = _changed_values(
            tuple(
                (key, before.scanner_versions.get(key), after.scanner_versions.get(key))
                for key in sorted(before.scanner_versions.keys() | after.scanner_versions.keys())
            )
        )
        reference = {module.key: module for module in before.modules}
        selected = {module.key: module for module in after.modules}
        changes = Text(overflow="fold")
        for key in sorted(reference.keys() & selected.keys()):
            details = self._check_changes(reference[key], selected[key])
            if details:
                if changes:
                    changes.append("\n\n")
                changes.append(clean(key) + "\n", style="bold cyan")
                changes.append_text(details)
        for title, details in (
            ("RUN CONFIGURATION", configuration),
            ("SCANNER VERSIONS", scanners),
            ("CHECK PROVENANCE", changes),
        ):
            if details:
                result.append(f"\n\n{title}\n", style="bold cyan")
                result.append_text(details)
        if not (configuration or scanners or changes):
            result.append("\n\nNo differences in recorded scanner versions or configuration.")
        return result

    @staticmethod
    def _check_changes(before: ModuleResult, after: ModuleResult) -> Text:
        left, right = before.plugin, after.plugin
        return _changed_values(
            (
                ("Engine", before.engine, after.engine),
                ("Engine version", before.engine_version, after.engine_version),
                ("Mode", before.mode, after.mode),
                ("Plugin ID", left.plugin_id if left else None, right.plugin_id if right else None),
                (
                    "Plugin version",
                    left.plugin_version if left else None,
                    right.plugin_version if right else None,
                ),
                (
                    "Plugin check",
                    left.check_id if left else None,
                    right.check_id if right else None,
                ),
                ("Host API", left.host_api if left else None, right.host_api if right else None),
                (
                    "Package digest",
                    left.package_digest if left else None,
                    right.package_digest if right else None,
                ),
                (
                    "Config digest",
                    left.config_digest if left else None,
                    right.config_digest if right else None,
                ),
                (
                    "Coverage unit",
                    before.coverage.unit if before.coverage else None,
                    after.coverage.unit if after.coverage else None,
                ),
            )
        )

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="comparison-changes"):
            yield Static(self._details(), id="compare-change-details")
        yield ShortcutFooter()

    def on_mount(self) -> None:
        self.query_one("#comparison-changes", VerticalScroll).focus()

    def action_back(self) -> None:
        self.app.pop_screen()


class FindingCountsScreen(Screen[None]):
    """Show distributions from each stored report using its own finding labels."""

    BINDINGS = [Binding("escape", "back", "Back")]
    CSS = """
    #finding-counts-content { height: 1fr; padding: 0 1; }
    #finding-counts-content Static { height: auto; }
    #counts-run-ids, #counts-context { margin-bottom: 1; }
    """

    def __init__(self, reference: RunRecord, selected: RunRecord) -> None:
        super().__init__()
        self.reference = reference
        self.selected = selected

    def _counts_table(self, *, compact: bool = False) -> Table:
        before, after = self.reference.findings, self.selected.findings
        before_severity = Counter(finding.severity for finding in before)
        after_severity = Counter(finding.severity for finding in after)
        before_relation = Counter(finding.baseline_relation for finding in before)
        after_relation = Counter(finding.baseline_relation for finding in after)
        table = report_table(separate_rows=False)
        table.add_column("Findings", ratio=2, overflow="fold")
        table.add_column("Ref." if compact else "Reference", ratio=1, justify="right")
        table.add_column("Sel." if compact else "Selected", ratio=1, justify="right")
        table.add_row(
            Text("Total", style="bold"), self._count(len(before)), self._count(len(after))
        )
        table.add_row("", "", "")
        table.add_row(Text("SEVERITY", style="bold cyan"), "", "")
        for severity in reversed(list(Severity)):
            table.add_row(
                severity.value,
                self._count(before_severity[severity]),
                self._count(after_severity[severity]),
            )
        table.add_row("", "", "")
        table.add_row(Text("RECORDED RELATION", style="bold cyan"), "", "")
        for relation in BaselineRelation:
            table.add_row(
                relation.value,
                self._count(before_relation[relation]),
                self._count(after_relation[relation]),
            )
        return table

    @staticmethod
    def _count(value: int) -> Text:
        return Text(str(value), style="bold" if value else "dim")

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="finding-counts-content"):
            yield Static(Text("FINDING COUNTS", style="bold cyan"))
            yield Static(
                f"Reference: {clean(self.reference.run_id)}\n"
                f"Selected: {clean(self.selected.run_id)}",
                id="counts-run-ids",
                markup=False,
            )
            yield Static(
                Text(
                    "Baseline labels come from each run’s own comparison. "
                    "Counts represent finding records.",
                    style="dim",
                ),
                id="counts-context",
            )
            yield Static(self._counts_table(compact=True), id="compare-finding-counts")
        yield ShortcutFooter()

    def on_mount(self) -> None:
        self.query_one("#finding-counts-content", VerticalScroll).focus()
        self._layout_for(self.size.width)

    def on_resize(self, event: Resize) -> None:
        self._layout_for(event.size.width)

    def _layout_for(self, width: int) -> None:
        for table in self.query("#compare-finding-counts").results(Static):
            table.update(self._counts_table(compact=width < COMPACT_TABLE_WIDTH))

    def action_back(self) -> None:
        self.app.pop_screen()


class ResultsScreen(Screen[None]):
    """Show recorded module outcomes and open individual findings."""

    BINDINGS = [
        Binding("escape", "back", "Back", priority=True),
        Binding("q", "back", "Back"),
        Binding("enter", "open_finding", "Open finding", priority=True),
        Binding("slash", "search_findings", "Search"),
        Binding("e", "export_run", "Export"),
        Binding("s", "preview_coordinator", "Coordinator preview"),
        Binding("a", "show_advisories", "Advisories"),
        Binding("c", "clear_search", "Clear search"),
        Binding("left_square_bracket", "previous_page", "Previous page"),
        Binding("right_square_bracket", "next_page", "Next page"),
    ]
    CSS = """
    #results-content { height: 1fr; padding: 0 1; }
    #results-context { height: auto; max-height: 35%; }
    #findings-pane { height: 1fr; }
    #results-summary, #policy-context, #results-modules, #findings-heading { height: auto; }
    #findings-list { height: 1fr; min-height: 5; }
    #findings-search { height: 3; }
    #findings-columns { height: auto; padding-right: 1; }
    #findings-list ListItem { padding: 0; }
    """

    def __init__(
        self, record: RunRecord, *, advisory: bool = False, store: Store | None = None
    ) -> None:
        super().__init__()
        self.record = record
        self.store = store
        self.advisory = advisory
        self.advisory_modules = tuple(m for m in record.modules if m.mode == Mode.ADVISORY)
        self.modules = (
            self.advisory_modules
            if advisory
            else tuple(m for m in record.modules if m.mode != Mode.ADVISORY)
        )
        self.findings_label = "ADVISORY FINDINGS" if advisory else "FINDINGS"
        self.all_findings = [(m.key, f) for m in self.modules for f in m.findings]
        self.finding_count = len(self.all_findings)
        self.matches = self.all_findings[:]
        self.findings: list[tuple[str, Finding]] = []
        self.search_query = ""
        self.page = 0
        self.page_size = 50

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical(id="results-content"):
            with VerticalScroll(id="results-context"):
                yield from self._compose_context()
            with Vertical(id="findings-pane"):
                yield Static(self.findings_label, id="findings-heading", markup=False)
                search = Input(
                    placeholder="Search text or severity:high · Enter applies",
                    id="findings-search",
                )
                search.display = False
                yield search
                yield Static("", id="findings-columns", markup=False)
                yield ListView(id="findings-list")
        yield ShortcutFooter()

    def _compose_context(self) -> ComposeResult:
        if self.advisory:
            heading = Text("ADVISORY RESULTS  ", style="bold cyan")
            heading.append(clean(self.record.target_id) + "\n", style="bold")
            heading.append(f"Run: {clean(self.record.run_id)}\n")
            heading.append("Model suggestions and runtime observations for human review.")
            yield Static(heading, id="results-summary", markup=False)
            yield Static(render_modules(self.modules), id="results-modules", markup=False)
            return
        verdict = self.record.verdict
        policy = (
            f"{clean(verdict.status.value)} (exit {verdict.exit_code})"
            if verdict is not None
            else "not evaluated"
        )
        summary = Text()
        summary.append("RUN RESULTS  ", style="bold cyan")
        summary.append(clean(self.record.target_id) + "\n", style="bold")
        summary.append(
            f"Run: {clean(self.record.run_id)}  |  Profile: {clean(self.record.profile)}\n"
        )
        summary.append("Recorded status: ", style="dim")
        summary.append(
            clean(self.record.status.value), style=status_style(self.record.status.value)
        )
        summary.append("  |  Policy: ", style="dim")
        summary.append(
            policy, style="yellow" if verdict is None else status_style(verdict.status.value)
        )
        count_label = "Check findings" if self.advisory_modules else "Findings"
        summary.append(
            f"\nStarted: {clean(self.record.started_at)}  |  {count_label}: {self.finding_count}\n"
        )
        checkout = self.record.checkout
        if checkout is not None:
            head_match = checkout.revision_matches
            summary.append(
                f"Declared head: {clean(self.record.head_sha or 'none')}  |  "
                f"Observed Git HEAD: {clean(checkout.observed_head or 'unknown')}\n"
                f"Git HEAD after scan: {clean(checkout.head_after or 'unknown')}\n"
                f"Checkout: {checkout.state_before} before, {checkout.state_after} after; "
                f"head match: {head_match if head_match is not None else 'unknown'}. "
                "Git status excludes ignored files and cannot prove the tree "
                "stayed unchanged.\n"
            )

        yield Static(summary, id="results-summary", markup=False)
        if verdict is not None:
            details = Text()
            details.append("\nPOLICY CONTEXT\n", style="bold cyan")
            details.append(f"Baseline: {clean(verdict.baseline.state)}")
            if verdict.baseline.reason:
                details.append(f" — {clean(verdict.baseline.reason)}", style="yellow")
            details.append("\n")
            if verdict.baseline.source:
                details.append(f"Source: {clean(verdict.baseline.source)}\n", style="dim")
            if verdict.baseline.base_sha:
                details.append(f"Base revision: {clean(verdict.baseline.base_sha)}\n", style="dim")
            if verdict.baseline.uncompared:
                details.append("Not compared:\n", style="yellow")
                for key, reason in verdict.baseline.uncompared.items():
                    details.append(f"  {clean(key)}: {clean(reason)}\n")
            if verdict.incomplete:
                details.append("Policy incomplete reasons:\n", style="yellow")
                for reason in verdict.incomplete:
                    details.append(f"  • {clean(reason)}\n")
            yield Static(details, id="policy-context", markup=False)
        yield Static(render_modules(self.modules), id="results-modules", markup=False)

    async def on_mount(self) -> None:
        await self._show_page()

    async def _show_page(self) -> None:
        listing = self.query_one("#findings-list", ListView)
        await listing.clear()
        start = self.page * self.page_size
        self.findings = self.matches[start : start + self.page_size]
        heading = self.query_one("#findings-heading", Static)
        if not self.all_findings:
            message = (
                "No advisory findings recorded. Check advisory module coverage above."
                if self.advisory
                else "No findings recorded for the quality and security checks."
                if self.advisory_modules
                else "No findings recorded. Check module statuses and coverage above."
            )
        elif not self.matches:
            message = "No findings match the search. Press / to change it or C to clear it."
        else:
            last = start + len(self.findings)
            suffix = f" · search: {clean(self.search_query)}" if self.search_query else ""
            message = (
                f"{self.findings_label} · {start + 1}–{last} of {len(self.matches)}"
                f" (total: {self.finding_count}){suffix}"
            )
        if not self.advisory and self.advisory_modules:
            count = sum(len(module.findings) for module in self.advisory_modules)
            message = f"A · Advisory results ({count})  |  {message}"
            heading.update(Text(message, no_wrap=True, overflow="ellipsis"))
        else:
            heading.update(message)
        listing.display = bool(self.findings)
        items: list[ListItem] = []
        columns = self.query_one("#findings-columns", Static)
        columns.display = bool(self.findings)
        if self.findings:
            widths = finding_column_widths(self.findings)
            columns.update(
                ResponsiveTable(
                    lambda compact: (
                        Text("Finding", style="bold cyan")
                        if compact
                        else finding_table(
                            widths,
                            *table_headings("Severity", "Baseline", "Rule", "Location", "Message"),
                        )
                    ),
                )
            )
            for _module, finding in self.findings:
                color = {
                    "critical": "bold red",
                    "high": "red",
                    "medium": "yellow",
                    "low": "cyan",
                }.get(finding.severity.value, "dim")
                cells = (
                    Text(clean(finding.severity.value).upper(), style=color),
                    Text(clean(finding.baseline_relation.value)),
                    Text(clean(finding.rule_id)),
                    Text(location(finding)),
                    Text(clean(finding.message)),
                )
                items.append(ListItem(Static(_finding_row(widths, cells))))
        if items:
            await listing.extend(items)
            listing.index = 0
        if not self.query_one("#findings-search", Input).display:
            self.set_focus(listing if items else self.query_one("#results-context", VerticalScroll))
        self.refresh_bindings()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        focused = self.focused
        editing = isinstance(focused, Input) and focused.id == "findings-search"
        if action == "open_finding":
            return bool(self.findings) and not editing
        if action == "export_run":
            return not editing
        if action == "show_advisories":
            return bool(self.advisory_modules) and not self.advisory and not editing
        if action == "preview_coordinator":
            return not self.advisory and not editing
        if action == "search_findings":
            return bool(self.all_findings) and not editing
        if action == "clear_search":
            return bool(self.search_query) and not editing
        if action == "previous_page":
            return self.page > 0 and not editing
        if action == "next_page":
            return (self.page + 1) * self.page_size < len(self.matches) and not editing
        return True

    def action_export_run(self) -> None:
        self.app.push_screen(ExportScreen(self.record))

    def action_preview_coordinator(self) -> None:
        self.app.push_screen(CoordinatorPreviewScreen(self.record))

    def action_show_advisories(self) -> None:
        self.app.push_screen(ResultsScreen(self.record, advisory=True, store=self.store))

    def action_search_findings(self) -> None:
        search = self.query_one("#findings-search", Input)
        search.display = True
        self.set_focus(search)
        self.refresh_bindings()

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "findings-search":
            return
        event.stop()
        self.search_query = event.value.strip()
        query = FindingQuery.parse(self.search_query)
        self.matches = [
            (module, finding)
            for module, finding in self.all_findings
            if query.matches(module, finding, clean)
        ]
        self.page = 0
        event.input.display = False
        await self._show_page()

    async def action_clear_search(self) -> None:
        self.search_query = ""
        self.query_one("#findings-search", Input).value = ""
        self.matches = self.all_findings[:]
        self.page = 0
        await self._show_page()

    async def action_previous_page(self) -> None:
        if self.page > 0:
            self.page -= 1
            await self._show_page()

    async def action_next_page(self) -> None:
        if (self.page + 1) * self.page_size < len(self.matches):
            self.page += 1
            await self._show_page()

    def action_open_finding(self) -> None:
        self._open_finding(self.query_one("#findings-list", ListView).index)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        self._open_finding(event.list_view.index)

    def _open_finding(self, index: int | None) -> None:
        if index is not None and index < len(self.findings):
            module, finding = self.findings[index]
            self.app.push_screen(
                FindingScreen(
                    module, finding, self.record, advisory=self.advisory, store=self.store
                )
            )

    def action_back(self) -> None:
        search = self.query_one("#findings-search", Input)
        if search.display:
            search.display = False
            search.value = self.search_query
            if self.findings:
                self.query_one("#findings-list", ListView).focus()
            else:
                self.query_one("#results-context", VerticalScroll).focus()
            self.refresh_bindings()
        else:
            self.app.pop_screen()


def _copyable_location(finding: Finding) -> str | None:
    raw = finding.path
    if (
        normalize_path(raw) != raw
        or clean(raw) != raw
        or any(marker in raw for marker in (REDACTED, "~", "…", ":", "<", ">"))
    ):
        return None
    return location(finding)


class FindingLocationScreen(Screen[None]):
    """Show the location and provenance recorded for a finding."""

    AUTO_FOCUS = "#finding-location-content"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("c", "copy_location", "Copy location"),
        Binding("s", "preview_source", "Source"),
    ]
    CSS = """
    #finding-location-content { height: 1fr; padding: 0 1; }
    #finding-location-content Static { height: auto; }
    """

    def __init__(
        self, module_key: str, finding: Finding, record: RunRecord, *, advisory: bool = False
    ) -> None:
        super().__init__()
        self.finding = finding
        self.record = record
        self.module = next((module for module in record.modules if module.key == module_key), None)
        self.coordinate = _copyable_location(finding)
        self.advisory = advisory
        self.source_revision = (
            preview_revision(record)
            if self.coordinate is not None
            and finding.span is not None
            and not advisory
            and finding.provenance
            and all(item.get("path_preserved") is True for item in finding.provenance)
            else None
        )

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="finding-location-content"):
            detail = Text(overflow="fold")
            detail.append("FINDING LOCATION\n", style="bold cyan")
            detail.append(clean(self.finding.rule_id) + "\n\n", style="bold")
            detail.append("RECORDED PATH\n", style="bold cyan")
            detail.append(f"{location(self.finding)}\n", style="bold")
            detail.append(f"Repository  {clean(self.record.repository)}\n")
            if self.advisory:
                detail.append("Advisory paths may point to artifacts.\n", style="dim")
            else:
                detail.append("Confirm the file and line in your checkout.\n", style="dim")
            if self.source_revision is not None:
                detail.append("Press S to preview the committed file.\n", style="dim")
            if not self.coordinate:
                detail.append(
                    "Location cannot be copied as a repository-relative path.\n", style="yellow"
                )
            detail.append("\nRECORDED REVISION\n", style="bold cyan")
            detail.append(f"Declared  {clean(self.record.head_sha or 'not recorded')}\n")
            checkout = self.record.checkout
            if checkout is None:
                detail.append("Checkout observations  not recorded\n", style="dim")
                detail.append("The report cannot identify the scanned checkout.\n", style="yellow")
            else:
                before = clean(checkout.observed_head or "not recorded")
                detail.append(f"Observed before  {before}\n")
                detail.append(f"Observed after  {clean(checkout.head_after or 'not recorded')}\n")
                detail.append(f"Checkout state  {checkout.state_before} / {checkout.state_after}\n")
                match checkout.revision_matches:
                    case True:
                        revision_match = "yes"
                    case False:
                        revision_match = "no"
                    case None:
                        revision_match = "unknown"
                detail.append(f"Declared head matches pre-run HEAD  {revision_match}\n")
                if (
                    checkout.revision_matches is not True
                    or checkout.state_before != "clean"
                    or checkout.state_after != "clean"
                    or checkout.observed_head is None
                    or checkout.observed_head != checkout.head_after
                ):
                    detail.append("These coordinates may differ from Git HEAD.\n", style="yellow")
            detail.append("\nSCANNER\n", style="bold cyan")
            detail.append(
                f"{clean(self.finding.engine)}  {clean(self.finding.engine_version or 'unknown')}\n"
            )
            if self.module is not None and self.module.plugin is not None:
                plugin = self.module.plugin
                detail.append(f"Plugin  {clean(plugin.plugin_id)} {clean(plugin.plugin_version)}\n")
                detail.append(f"Check  {clean(plugin.check_id)}\n")
                detail.append(f"Config digest  {clean(plugin.config_digest)}\n", style="dim")
            yield Static(detail, id="finding-location-report", markup=False)
        yield ShortcutFooter(include_app_navigation=False, include_palette=True)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "copy_location":
            return self.coordinate is not None
        if action == "preview_source":
            return self.source_revision is not None
        return True

    def action_copy_location(self) -> None:
        if self.coordinate is not None:
            self.app.copy_to_clipboard(self.coordinate)
            self.notify("Clipboard copy requested. Use terminal selection for manual copy.")

    def action_preview_source(self) -> None:
        span = self.finding.span
        if self.source_revision is not None and span is not None:
            self.app.push_screen(
                SourcePreviewScreen(self.finding.path, self.source_revision, span.line_start)
            )

    def action_back(self) -> None:
        self.app.pop_screen()


class FindingScreen(Screen[None]):
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("q", "back", "Back"),
        Binding("e", "export_run", "Export run"),
        Binding("w", "propose_waiver", "Waiver proposal"),
        Binding("t", "triage", "Triage"),
        Binding("l", "finding_location", "Location"),
    ]
    CSS = """
    #finding-content { height: 1fr; padding: 0 1; }
    #finding-detail { height: auto; }
    """

    def __init__(
        self,
        module: str,
        finding: Finding,
        record: RunRecord,
        *,
        advisory: bool = False,
        store: Store | None = None,
    ) -> None:
        super().__init__()
        self.module = module
        self.finding = finding
        self.record = record
        self.advisory = advisory
        self.store = store
        self.waiver_eligible = not advisory and can_propose_waiver(module, finding, record)

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="finding-content"):
            detail = render_finding(self.module, self.finding)
            if self.advisory:
                heading = Text().append("ADVISORY · HUMAN REVIEW\n\n", style="bold cyan")
                result = next(
                    (item for item in self.record.modules if item.key == self.module), None
                )
                if result and result.note:
                    heading.append("MODULE CONTEXT\n", style="bold cyan")
                    heading.append(clean_block(result.note) + "\n\n")
                detail = heading.append_text(detail)
            yield Static(detail, id="finding-detail", markup=False)
        yield ShortcutFooter()

    def on_mount(self) -> None:
        self.query_one("#finding-content", VerticalScroll).focus()

    def action_finding_location(self) -> None:
        self.app.push_screen(
            FindingLocationScreen(self.module, self.finding, self.record, advisory=self.advisory)
        )

    def action_export_run(self) -> None:
        self.app.push_screen(ExportScreen(self.record))

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "triage":
            return self.store is not None
        return action != "propose_waiver" or self.waiver_eligible

    def action_triage(self) -> None:
        if self.store is not None:
            self.app.push_screen(TriageScreen(self.store, self.record, self.module, self.finding))

    def action_propose_waiver(self) -> None:
        if self.waiver_eligible:
            self.app.push_screen(WaiverProposalScreen(self.module, self.finding))

    def action_back(self) -> None:
        self.app.pop_screen()
