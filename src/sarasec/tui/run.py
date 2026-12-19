"""Launch a local plan, apply shared policy, and persist the evaluated run."""

from __future__ import annotations

import asyncio
import sqlite3
import subprocess
import threading
from collections import deque
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from time import monotonic
from typing import Literal

from rich.console import Group
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.message import Message
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, Collapsible, Header, Input, Label, OptionList, Select, Static
from textual.widgets.option_list import Option

from sarasec.baseline.load import (
    BaselineError,
    ComparisonFiles,
    baseline_evidence_unusable_reason,
    check_target,
    load_baseline_file,
    load_comparison_files,
    verified,
)
from sarasec.config.schema import Manifest
from sarasec.core.adapter import default_adapters
from sarasec.core.executor import CommandPolicy
from sarasec.core.planner import Context, Plan, PlanEntry, PlanStatus
from sarasec.core.runner import ModuleProgress, compute_seal, execute_plan
from sarasec.core.store import Store, StoreError
from sarasec.core.text import safe_text
from sarasec.findings.models import CheckoutProvenance, ModuleResult, ModuleStatus, RunRecord
from sarasec.findings.redaction import redact
from sarasec.plugins.adapter import merged_adapters
from sarasec.plugins.registry import PluginRegistry, load_registry
from sarasec.policy.engine import evaluate
from sarasec.tui.findings import HistoryScreen, ResultsScreen, render_modules, status_style
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.health import HealthConfirmationScreen, service_health_scope
from sarasec.tui.inputs import PrintableInput
from sarasec.tui.tables import report_table


def _display(value: object, limit: int = 1000) -> str:
    """Redact stored or scanner-derived text before rendering it in the terminal."""
    return safe_text(redact(str(value), limit))


def _current_revision(repo: Path) -> str | None:
    """Read the checkout's current commit without a shell; tolerate non-git directories."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
            timeout=2,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    revision = result.stdout.strip()
    return revision if revision else None


def _checkout_state(repo: Path) -> tuple[str | None, Literal["clean", "dirty", "unknown"]]:
    """Observe Git state; ignored files and changes during a scan are not captured."""
    revision = _current_revision(repo)
    if revision is None:
        return None, "unknown"
    try:
        result = subprocess.run(
            # Git status normally refreshes and writes the index, even for a clean checkout.
            ["git", "--no-optional-locks", "status", "--porcelain=v1", "--untracked-files=normal"],
            cwd=repo,
            check=True,
            capture_output=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return revision, "unknown"
    return revision, "dirty" if result.stdout else "clean"


def run_local_plan(
    plan: Plan,
    manifest: Manifest,
    registry: PluginRegistry,
    store: Store,
    repo: Path,
    cancel: threading.Event,
    *,
    baseline: RunRecord | None = None,
    baseline_source: str | None = None,
    head_sha: str | None = None,
    base_sha: str | None = None,
    comparison: ComparisonFiles | None = None,
    confirmed_health_plan: str | None = None,
    on_module: ModuleProgress | None = None,
) -> RunRecord:
    """Execute, evaluate and persist a local plan using shared backend services."""
    if not repo.is_dir():
        raise ValueError("Choose an existing repository directory")
    scope = service_health_scope(plan, manifest, registry)
    if scope is not None and scope.plan_digest != confirmed_health_plan:
        raise ValueError("Confirm this service health request before starting the run.")
    if baseline is not None:
        baseline = verified(baseline)
        check_target(baseline, manifest.target.id, manifest.target.repository)
        if baseline.head_sha is None:
            raise BaselineError("Selected baseline does not record the revision it scanned")
        if not base_sha:
            raise BaselineError("Enter the base revision scanned by the selected baseline")
        if baseline.head_sha != base_sha:
            raise BaselineError(
                f"Selected baseline scanned {baseline.head_sha[:12]}, not base revision "
                f"{base_sha[:12]}"
            )
        if reason := baseline_evidence_unusable_reason(baseline):
            raise BaselineError(reason)
    observed_head, state_before = _checkout_state(repo)
    store.recover_interrupted()
    with ExitStack() as leases:

        def on_start(run_id: str, started_at: str) -> None:
            store.begin_run(run_id, plan.target_id, started_at)
            leases.enter_context(store.keep_alive(run_id))

        record = execute_plan(
            plan,
            manifest,
            repo,
            merged_adapters(default_adapters(), plan, manifest, registry),
            policy=CommandPolicy(allowed_binaries=frozenset()),
            cancel=cancel,
            head_sha=head_sha,
            base_sha=base_sha,
            on_start=on_start,
            on_module=on_module,
        )
        head_after, state_after = _checkout_state(repo)
        checkout = CheckoutProvenance(
            observed_head=observed_head,
            state_before=state_before,
            state_after=state_after,
            head_after=head_after,
            revision_matches=(head_sha == observed_head) if head_sha and observed_head else None,
        )
        record = record.model_copy(update={"checkout": checkout})
        record = record.model_copy(update={"integrity": compute_seal(record)})
        record = evaluate(
            record,
            manifest,
            baseline=baseline,
            baseline_source=baseline_source,
            lines=comparison.lines if comparison is not None else None,
            renames=comparison.renames if comparison is not None else None,
        )
        store.save_run(record)
        return record


_OUTSIDE_RETRY = "Outside this single-check retry."


def _retryable(entry: PlanEntry) -> bool:
    return (
        entry.status is PlanStatus.PLANNED
        and not entry.network_active
        and entry.network_preview is None
    )


def _retry_plan(plan: Plan, key: str) -> Plan:
    matching = [entry for entry in plan.entries if entry.key == key]
    if plan.context is not Context.LOCAL or len(matching) != 1 or not _retryable(matching[0]):
        raise ValueError("Retry requires one planned offline check from a local run.")
    entries = tuple(
        replace(
            entry,
            status=PlanStatus.NOT_CONFIGURED,
            reason=_OUTSIDE_RETRY,
            network_preview=None,
        )
        if entry.key != key and entry.status is PlanStatus.PLANNED
        else entry
        for entry in plan.entries
    )
    return replace(plan, entries=entries)


def _retry_registry(plan: Plan, key: str, store: Store) -> PluginRegistry:
    planned = [entry for entry in plan.entries if entry.status is PlanStatus.PLANNED]
    if (
        plan.context is not Context.LOCAL
        or len(planned) != 1
        or planned[0].key != key
        or not _retryable(planned[0])
    ):
        raise ValueError("The retry plan must contain exactly one planned offline check.")
    pinned = planned[0].plugin
    registry = load_registry(store)
    registered = registry.check(key)
    if pinned is None:
        if registered is not None:
            raise ValueError("Check registration changed. Open a new plan.")
    elif (
        registered is None
        or not registered.available
        or registered.check_id != pinned.check_id
        or registered.plugin.digest != pinned.package_digest
        or registered.check.permissions.network
    ):
        raise ValueError("Check registration changed. Open a new plan.")
    return registry


class RetryCheckScreen(ModalScreen[str | None]):
    AUTO_FOCUS = "#retry-checks"
    BINDINGS = [Binding("escape", "dismiss", "Back")]
    CSS = """
    RetryCheckScreen { align: center middle; }
    #retry-dialog { width: 68; max-width: 100%; height: 85%; max-height: 18;
                    border: solid $accent; background: $surface; padding: 0 1; }
    #retry-dialog Static { height: auto; }
    #retry-checks { height: 1fr; min-height: 2; }
    """

    def __init__(self, keys: tuple[str, ...]) -> None:
        super().__init__()
        self.keys = keys

    def compose(self) -> ComposeResult:
        with Vertical(id="retry-dialog"):
            yield Static(Text("RETRY CHECK", style="bold cyan"), markup=False)
            yield Static("Enter selects an offline check and opens run setup.", markup=False)
            yield OptionList(
                *(Option(Text(_display(key), overflow="fold"), id=key) for key in self.keys),
                id="retry-checks",
            )
        yield ShortcutFooter(include_app_navigation=False)

    def on_mount(self) -> None:
        self.query_one(OptionList).highlighted = 0

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_id in self.keys:
            self.dismiss(event.option_id)


class RunProgress(Message):
    def __init__(self, key: str, result: ModuleResult | None) -> None:
        super().__init__()
        self.key = key
        self.result = result


class RunFinished(Message):
    def __init__(self, record: RunRecord | None, error: str | None) -> None:
        super().__init__()
        self.record = record
        self.error = error


def render_run_result(record: RunRecord) -> Group:
    text = Text("RUN RESULTS\n", style="bold cyan", overflow="fold")
    text.append(
        f"{_display(record.target_id, 120)} · {_display(record.profile, 120)}\n", style="dim"
    )
    verdict = record.verdict
    if verdict is not None:
        text.append("Policy  ", style="bold")
        text.append(verdict.status.value, style=status_style(verdict.status.value))
        text.append(f"   Baseline: {_display(verdict.baseline.state)}\n")
        if verdict.baseline.reason:
            text.append(f"Baseline: {_display(verdict.baseline.reason)}\n", style="yellow")
    policy_notes = Text(overflow="fold")
    if verdict is not None:
        # Policy repeats these module errors in its incomplete reasons. Results retains
        # the full verdict; the launch summary shows each reason once.
        shown = {
            f"{module.key}: {module.status.value} ({module.reason})"
            for module in record.modules
            if module.reason
        }
        notes = [reason for reason in verdict.incomplete if reason not in shown]
        if notes:
            policy_notes.append("\nOTHER POLICY NOTES\n", style="bold cyan")
            for note in notes:
                policy_notes.append(f"  {_display(note)}\n", style="yellow")
    return Group(text, render_modules(record.modules), policy_notes)


class RunScreen(Screen[None]):
    """Collect run settings and execute off the terminal event loop."""

    BINDINGS = [
        Binding("escape", "back", "Back", priority=True),
        Binding("q", "back", "Back"),
        Binding("ctrl+x", "cancel_run", "Cancel run", priority=True, id="run-key-cancel"),
        Binding("ctrl+enter", "start_run", "Start", priority=True),
        Binding("enter", "setup_enter", show=False, priority=True),
        Binding("down", "setup_next", show=False, priority=True),
        Binding("up", "setup_previous", show=False, priority=True),
        Binding("f", "results", "Results", id="run-key-results"),
        Binding("t", "retry_check", "Retry"),
        Binding("h", "history", "History"),
        Binding("l", "toggle_activity", "Activity", id="run-key-activity"),
        Binding("slash", "search_activity", "Search activity"),
        Binding("y", "copy_activity", "Copy diagnostics"),
    ]
    CSS = """
    #run-layout { height: 1fr; padding: 0 1; }
    #run-content { height: 1fr; }
    .run-section { height: auto; border: round $primary; padding: 0 1; margin-bottom: 1; }
    .section-heading { height: auto; color: $text-accent; text-style: bold; margin-top: 1; }
    .section-help { height: auto; color: $text-muted; margin-bottom: 1; }
    #run-intro, #run-status, #run-result, #run-baseline-info, #run-head-info { height: auto; }
    #run-progress, #run-activity { height: auto; display: none; }
    #run-activity-filter { display: none; }
    #run-repo, #run-head, #run-base { height: 3; }
    #run-baseline { width: 100%; }
    #run-start { height: 3; margin-top: 1; }
    """

    def __init__(
        self,
        plan: Plan,
        manifest: Manifest,
        registry: PluginRegistry,
        store: Store,
        *,
        checkout: Path | None = None,
        retry_key: str | None = None,
    ) -> None:
        super().__init__()
        self.plan = plan
        self.manifest = manifest
        self.registry = registry
        self.store = store
        self.checkout = checkout if checkout is not None else Path.cwd().resolve()
        self.comparison: ComparisonFiles | None = None
        self.retry_key = retry_key
        self.retry_options: tuple[str, ...] = ()
        self.cancel_event = threading.Event()
        self.running = False
        self.finished = False
        self.preparing = False
        self.ready = False
        self._back_pending = False
        self.head_default = ""
        self.head_manually_edited = False
        self.record: RunRecord | None = None
        self.active_checks: set[str] = set()
        self.processed = 0
        self.recent_results: deque[ModuleResult] = deque(maxlen=5)
        self.activity: deque[Text] = deque(maxlen=200)
        self.activity_count = 0
        self.last_activity_error: str | None = None
        self.showing_activity = False
        self.run_started_at = 0.0
        self.baselines: dict[str, RunRecord] = {}
        self.baseline_warning = ""
        self.baseline_default: str | None = None

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical(id="run-layout"):
            with VerticalScroll(id="run-content"):
                with Vertical(classes="run-section"):
                    yield Static(
                        f"{'RETRY CHECK' if self.retry_key is not None else 'RUN CHECKS'} · "
                        f"{safe_text(self.plan.target_id)} · "
                        f"{safe_text(self.plan.profile)} profile",
                        id="run-intro",
                        classes="section-heading",
                        markup=False,
                    )
                    if self.retry_key is not None:
                        yield Static(
                            f"Check: {_display(self.retry_key)}. Uses the previous run's plan. "
                            "Other planned checks remain incomplete. Start saves a new report.",
                            id="run-retry-scope",
                            classes="section-help",
                            markup=False,
                        )
                    else:
                        yield Static(
                            "Uses the effective configuration and plan. "
                            "A scoped service health request requires destination confirmation.",
                            classes="section-help",
                            markup=False,
                        )
                with Vertical(classes="run-section"):
                    yield Static("1  CHECKOUT", classes="section-heading")
                    yield Static(
                        "Choose the local folder to analyze. Defaults to the directory where "
                        "SaraSec was started. Press Enter or Down to continue.",
                        classes="section-help",
                        markup=False,
                    )
                    yield Label("Repository folder", id="run-repo-label")
                    yield Input(value=str(self.checkout), id="run-repo")
                with Vertical(classes="run-section"):
                    yield Static("2  BASELINE (OPTIONAL)", classes="section-heading")
                    yield Static(
                        "Leave this as No baseline for a standalone run. To compare, choose a "
                        "verified run for this target; its revision will fill the Base field "
                        "below. Press Enter to open the choices; Down moves to Base.",
                        classes="section-help",
                        markup=False,
                    )
                    yield Select(
                        [("No baseline · evaluate without comparison", "")],
                        allow_blank=False,
                        value="",
                        id="run-baseline",
                    )
                    yield Static("Loading recent runs…", id="run-baseline-info", markup=False)
                with Vertical(classes="run-section"):
                    yield Static("3  REVISIONS", classes="section-heading")
                    yield Static(
                        "Head defaults to the current commit in the checkout above. Base is "
                        "filled from the selected baseline and must match it exactly. Use Down "
                        "through Base and Head to reach Start run. Head is declared metadata; "
                        "checkout state is recorded before and after the scan.",
                        classes="section-help",
                        markup=False,
                    )
                    yield Label("Base revision", id="run-base-label")
                    yield Input(placeholder="Only needed when you select a baseline", id="run-base")
                    yield Label("Head revision", id="run-head-label")
                    yield Input(placeholder="Reading current checkout…", id="run-head")
                    yield Static("", id="run-head-info", markup=False)
                with Collapsible(title="Comparison files (optional)", id="run-comparison"):
                    yield Label("Exported baseline JSON instead of a stored run")
                    yield Input(
                        placeholder="Path to an exported run report", id="run-baseline-file"
                    )
                    yield Label("Diff from git diff --no-color -U0 -M BASE HEAD")
                    yield Input(placeholder="Path to a diff file", id="run-diff")
                    yield Label("Rename list from git diff --name-status -M BASE HEAD")
                    yield Input(placeholder="Path to a rename list", id="run-renames")
                yield Static(
                    "Tab to Comparison files for changed-line matching. Ctrl+X cancels a run.",
                    id="run-details",
                    classes="section-help",
                    markup=False,
                )
                yield Static("", id="run-progress", markup=False)
                yield PrintableInput(
                    placeholder="Filter activity",
                    id="run-activity-filter",
                    max_length=300,
                    compact=True,
                )
                yield Static("", id="run-activity", markup=False)
                yield Static("", id="run-result", markup=False)
            yield Button("Start run", id="run-start", disabled=True)
            yield Static(
                "Ready · Review the checkout, then start the run.",
                id="run-status",
                markup=False,
            )
        yield ShortcutFooter(id="run-shortcuts", include_app_navigation=False)

    def on_mount(self) -> None:
        self.query_one("#run-repo", Input).focus()
        # Wait until the first refresh so Select's internal overlay is mounted before
        # the async loader calls set_options (notably on Windows/Python 3.12).
        self.call_after_refresh(self._start_initial_values)

    def _start_initial_values(self) -> None:
        if self.is_attached:
            self.run_worker(
                self._load_initial_values(), name="load-run-defaults", group="run-setup"
            )

    async def _load_initial_values(self) -> None:
        repo = Path(self.query_one("#run-repo", Input).value)
        (choices, self.baselines, info), revision = await asyncio.gather(
            asyncio.to_thread(self._read_baselines), asyncio.to_thread(_current_revision, repo)
        )
        if not self.is_attached:
            return
        try:
            self.query_one("#run-baseline", Select).set_options(choices)
            self.query_one("#run-baseline-info", Static).update(info)
            self.head_default = revision or ""
            self.query_one("#run-head", Input).value = self.head_default
            self.query_one("#run-head-info", Static).update(
                f"Defaulted to current commit {self.head_default[:12]}."
                if revision
                else (
                    "Could not read a Git commit here. Enter a revision if you have one; "
                    "it is optional."
                )
            )
            self.query_one("#run-start", Button).disabled = False
        except NoMatches:
            return  # the screen is closing: its form is already gone, so there is nothing to fill
        self.ready = True
        self.refresh_bindings()

    def _read_baselines(self) -> tuple[list[tuple[str, str]], dict[str, RunRecord], str]:
        choices: list[tuple[str, str]] = [("No baseline · evaluate without comparison", "")]
        baselines: dict[str, RunRecord] = {}
        rejected = 0
        try:
            rows = self.store.list_runs(target_id=self.plan.target_id, limit=20)
            for run_id, target_id, status, started_at in rows:
                try:
                    record = self.store.get_run(run_id)
                    if record is None or target_id != self.plan.target_id:
                        rejected += 1
                        continue
                    record = verified(record)
                    check_target(record, self.plan.target_id, self.manifest.target.repository)
                    if record.only is not None:
                        rejected += 1
                        continue
                except (BaselineError, StoreError, sqlite3.Error, OSError, ValueError):
                    rejected += 1
                    continue
                baselines[run_id] = record
                revision = (record.head_sha or "revision unknown")[:12]
                label = f"{started_at} · {status} · {revision} · {run_id[:12]}"
                choices.append((_display(label, 300), run_id))
            info = (
                f"{len(baselines)} verified stored run(s) available for this target."
                if baselines
                else (
                    "No verified stored runs for this target; you can still run without a baseline."
                )
            )
            self.baseline_warning = (
                f" {rejected} stored run(s) excluded: diagnostic, missing, invalid, or mismatched."
                if rejected
                else ""
            )
            info += self.baseline_warning
        except (StoreError, sqlite3.Error, OSError) as exc:
            info = f"Could not load stored runs: {_display(exc)}"
            self.baseline_warning = f" {info}"
        return choices, baselines, info

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id != "run-baseline":
            return
        selected = event.value
        record = self.baselines.get(str(selected)) if selected else None
        base_input = self.query_one("#run-base", Input)
        if record is not None and record.head_sha:
            self.baseline_default = record.head_sha
            base_input.value = record.head_sha
        elif self.baseline_default is not None:
            if base_input.value.strip() == self.baseline_default:
                base_input.value = ""
            self.baseline_default = None
        self._update_baseline_info()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id in {"run-base", "run-baseline-file"}:
            self._update_baseline_info()
        elif event.input.id == "run-activity-filter" and self.showing_activity:
            self._render_activity()
        elif event.input.id == "run-head":
            self.head_manually_edited = event.value.strip() != self.head_default
            if self.head_manually_edited:
                self.query_one("#run-head-info", Static).update(
                    "Manually entered head is unverified and may differ from the checkout. "
                    "The observed Git HEAD is recorded when the run starts."
                )
            elif self.ready:
                self.query_one("#run-head-info", Static).update(
                    "Head will be refreshed from the selected checkout when the run starts."
                )

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "run-activity-filter":
            self.query_one("#run-content", VerticalScroll).focus()

    def _update_baseline_info(self) -> None:
        selected = self.query_one("#run-baseline", Select).value
        run_id = str(selected) if selected else ""
        base_input = self.query_one("#run-base", Input)
        if self.query_one("#run-baseline-file", Input).value.strip():
            info = (
                "Choose a stored baseline or enter a baseline file."
                if run_id
                else "Baseline file selected. Leave Base blank to use its recorded revision."
            )
            self.query_one("#run-baseline-info", Static).update(info)
            return
        if not run_id:
            self.query_one("#run-baseline-info", Static).update(
                "No baseline selected. Gate findings that cannot be compared may make the run "
                "incomplete." + self.baseline_warning
            )
            return
        record = self.baselines.get(run_id)
        if record is None:
            self.query_one("#run-baseline-info", Static).update(
                "Selected baseline is no longer available; reload the screen and choose again."
            )
            return
        revision = record.head_sha or "unknown"
        info = f"Baseline revision: {_display(revision, 128)}. "
        if record.head_sha and base_input.value.strip() == record.head_sha:
            info += "Declared base matches."
        elif record.head_sha:
            info += "Enter this exact revision as the base to enable comparison."
        else:
            info += "This run has no recorded revision and cannot be used as a baseline."
        self.query_one("#run-baseline-info", Static).update(info + self.baseline_warning)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "run-start":
            self.action_start_run()

    def action_start_run(self) -> None:
        if not self.ready or self.running or self.preparing or self.finished:
            return
        self.preparing = True
        self.refresh_bindings()
        self._set_setup_disabled(True)
        self.query_one("#run-status", Static).update("Preparing checkout and baseline details…")
        self._prepare_run()

    @work(group="run-prepare")
    async def _prepare_run(self) -> None:
        try:
            repo_value = self.query_one("#run-repo", Input).value.strip()
            if not repo_value:
                raise ValueError("Enter a checkout directory")
            repo = Path(repo_value).expanduser().resolve()
            if not repo.is_dir():
                raise ValueError("Choose an existing repository directory")
            baseline_id = self.query_one("#run-baseline", Select).value
            run_id = str(baseline_id) if baseline_id else None
            exported = self.query_one("#run-baseline-file", Input).value.strip()
            if run_id and exported:
                raise BaselineError("Choose a stored baseline or enter a baseline file")
            baseline, source = None, None
            if run_id:
                baseline = await asyncio.to_thread(self._validated_baseline, run_id)
                source = f"run {run_id}"
            elif exported:
                path = Path(exported).expanduser()
                baseline = self._validate_baseline(
                    await asyncio.to_thread(load_baseline_file, path)
                )
                source = f"file {path.name}"
            head_sha = self.query_one("#run-head", Input).value.strip() or None
            if not self.head_manually_edited:
                head_sha = await asyncio.to_thread(_current_revision, repo)
                self.head_default = head_sha or ""
                self.query_one("#run-head", Input).value = self.head_default
                self.query_one("#run-head-info", Static).update(
                    f"Defaulted to current commit {head_sha[:12]}."
                    if head_sha
                    else "No Git commit found for this folder; head revision left blank."
                )
            if not self.is_attached:
                return
            base_sha = self.query_one("#run-base", Input).value.strip() or None
            if baseline is not None:
                if baseline.head_sha is None:
                    raise BaselineError(
                        "Selected baseline does not record a revision; choose another run"
                    )
                if exported and not base_sha:
                    base_sha = baseline.head_sha
                if not base_sha:
                    raise BaselineError("Enter the base revision scanned by the selected baseline")
                if baseline.head_sha != base_sha:
                    raise BaselineError(
                        f"Base revision must match selected baseline {baseline.head_sha[:12]}"
                    )
            diff_value = self.query_one("#run-diff", Input).value.strip()
            renames_value = self.query_one("#run-renames", Input).value.strip()
            self.comparison = await asyncio.to_thread(
                load_comparison_files,
                Path(diff_value).expanduser() if diff_value else None,
                Path(renames_value).expanduser() if renames_value else None,
            )
            if not self.is_attached:
                return
            if self.app.screen is not self:
                self.preparing = False
                self._set_setup_disabled(False)
                self.refresh_bindings()
                self.query_one("#run-status", Static).update(
                    "Ready · Review the checkout, then start the run."
                )
                return
            scope = service_health_scope(self.plan, self.manifest, self.registry)
        except (OSError, RuntimeError, ValueError, StoreError, BaselineError, sqlite3.Error) as exc:
            self.preparing = False
            self._set_setup_disabled(False)
            self.refresh_bindings()
            self.query_one("#run-status", Static).update(
                f"Cannot start: {safe_text(redact(str(exc), 300))}"
            )
            self.query_one("#run-status", Static).scroll_visible(animate=False)
            return
        if scope is not None:
            self.app.push_screen(
                HealthConfirmationScreen(scope),
                lambda confirmed: self._begin_run(
                    repo,
                    baseline,
                    source,
                    head_sha,
                    base_sha,
                    scope.plan_digest if confirmed else None,
                    cancelled=not confirmed,
                ),
            )
            return
        self._begin_run(repo, baseline, source, head_sha, base_sha, None)

    def _begin_run(
        self,
        repo: Path,
        baseline: RunRecord | None,
        baseline_source: str | None,
        head_sha: str | None,
        base_sha: str | None,
        confirmed_health_plan: str | None,
        *,
        cancelled: bool = False,
    ) -> None:
        self.preparing = False
        if not self.is_attached:
            return
        if cancelled:
            self._set_setup_disabled(False)
            self.refresh_bindings()
            self.query_one("#run-status", Static).update("Service health request cancelled.")
            return
        self.running = True
        self.checkout = repo
        self.refresh_bindings()
        self.query_one("#run-status", Static).update("Running… Ctrl+X requests cancellation.")
        for control in self.query(".run-section, #run-comparison, #run-details, #run-start"):
            control.display = False
        self.run_started_at = monotonic()
        self._log_activity("Run started")
        self._render_progress()
        self._sync_run_view()
        self.query_one("#run-content", VerticalScroll).focus()
        self.run_in_background(
            repo, baseline, baseline_source, head_sha, base_sha, confirmed_health_plan
        )

    def _validated_baseline(self, run_id: str) -> RunRecord:
        stored = self.store.get_run(run_id)
        if stored is None:
            raise BaselineError("Selected baseline is no longer available")
        return self._validate_baseline(verified(stored))

    def _validate_baseline(self, baseline: RunRecord) -> RunRecord:
        check_target(baseline, self.plan.target_id, self.manifest.target.repository)
        if reason := baseline_evidence_unusable_reason(baseline):
            raise BaselineError(reason)
        return baseline

    def _set_setup_disabled(self, disabled: bool) -> None:
        for selector in (
            "#run-repo",
            "#run-baseline",
            "#run-base",
            "#run-head",
            "#run-start",
            "#run-comparison",
        ):
            widget = self.query_one(selector)
            widget.disabled = disabled

    @work(thread=True)
    def run_in_background(
        self,
        repo: Path,
        baseline: RunRecord | None,
        baseline_source: str | None,
        head_sha: str | None,
        base_sha: str | None,
        confirmed_health_plan: str | None = None,
    ) -> None:
        try:
            registry = (
                _retry_registry(self.plan, self.retry_key, self.store)
                if self.retry_key is not None
                else self.registry
            )
            record = run_local_plan(
                self.plan,
                self.manifest,
                registry,
                self.store,
                repo,
                self.cancel_event,
                baseline=baseline,
                baseline_source=baseline_source,
                head_sha=head_sha,
                base_sha=base_sha,
                comparison=self.comparison,
                confirmed_health_plan=confirmed_health_plan,
                on_module=self._post_progress,
            )
        except Exception as exc:
            self.post_message(RunFinished(None, redact(str(exc), 300)))
        else:
            self.post_message(RunFinished(record, None))

    def _post_progress(self, key: str, result: ModuleResult | None) -> None:
        self.post_message(RunProgress(key, result))

    def on_run_progress(self, event: RunProgress) -> None:
        if not self.running:
            return
        if event.result is None:
            self.active_checks.add(event.key)
            self._log_activity(f"Started: {_display(event.key, 200)}")
        else:
            self.active_checks.discard(event.key)
            self.processed += 1
            self.recent_results.append(event.result)
            module = event.result
            line = f"{_display(module.key, 200)} · {module.status.value}"
            if module.duration_ms:
                line += f" · {module.duration_ms / 1000:.1f}s"
            if module.coverage is not None:
                line += (
                    f" · analyzed {module.coverage.analyzed} {_display(module.coverage.unit, 100)}"
                )
            if module.note:
                line += f" · {_display(module.note, 300)}"
            self._log_activity(
                line,
                style=status_style(module.status.value),
                error=module.status is ModuleStatus.ERROR,
            )
        self._render_progress()

    def _log_activity(self, message: str, *, style: str = "", error: bool = False) -> None:
        message = _display(message)
        if error:
            self.last_activity_error = message
        elapsed = int(monotonic() - self.run_started_at)
        minutes, seconds = divmod(elapsed, 60)
        line = Text(f"+{minutes:02}:{seconds:02}  ", style="dim")
        line.append(message, style=style)
        self.activity.append(line)
        self.activity_count += 1
        if self.showing_activity:
            self._render_activity()

    def _render_activity(self) -> None:
        text = Text("RUN ACTIVITY\n", style="bold cyan", overflow="fold")
        text.append("Check events and diagnostics for this run\n\n", style="dim")
        if self.last_activity_error is not None:
            text.append("LAST ERROR  ", style="bold red")
            text.append(self.last_activity_error + "\n\n")
        omitted = self.activity_count - len(self.activity)
        if omitted:
            text.append(f"{omitted} earlier events omitted\n\n", style="dim")
        query = self.query_one("#run-activity-filter", Input).value.strip().casefold()
        matches = [line for line in self.activity if query in line.plain.casefold()]
        if query:
            text.append(f"{len(matches)} matches in {len(self.activity)} retained events\n\n")
        for line in matches:
            text.append_text(line)
            text.append("\n")
        self.query_one("#run-activity", Static).update(text)

    def _sync_run_view(self) -> None:
        self.query_one("#run-progress", Static).display = self.running and not self.showing_activity
        self.query_one("#run-activity-filter", Input).display = self.showing_activity
        self.query_one("#run-activity", Static).display = self.showing_activity
        self.query_one("#run-result", Static).display = self.finished and not self.showing_activity

    def action_toggle_activity(self) -> None:
        self.showing_activity = not self.showing_activity
        if self.showing_activity:
            self._render_activity()
        self._sync_run_view()
        content = self.query_one("#run-content", VerticalScroll)
        content.scroll_home(animate=False)
        content.focus()
        self.refresh_bindings()

    def action_search_activity(self) -> None:
        self.query_one("#run-activity-filter", Input).focus()

    def action_copy_activity(self) -> None:
        lines = ["SaraSec run activity"]
        omitted = self.activity_count - len(self.activity)
        if omitted:
            lines.append(f"{omitted} earlier events omitted")
        lines.extend(line.plain for line in self.activity)
        self.app.copy_to_clipboard("\n".join(lines))
        self.notify("Sent retained activity to the terminal clipboard.")

    def on_run_finished(self, event: RunFinished) -> None:
        self._finish(event.record, event.error)

    def _render_progress(self) -> None:
        total = len(self.plan.entries)
        text = Text("RUN PROGRESS\n", style="bold cyan", overflow="fold")
        text.append(
            f"{_display(self.plan.target_id, 120)} · {_display(self.plan.profile, 120)}\n",
            style="dim",
        )
        text.append(f"{self.processed} of {total} plan entries handled\n")
        if self.cancel_event.is_set():
            text.append("Cancellation requested · waiting for cleanup\n", style="yellow")
        elif self.active_checks:
            names = ", ".join(_display(key, 200) for key in sorted(self.active_checks))
            text.append(f"Running: {names}\n")
        elif self.processed == total:
            text.append("Finalizing policy and saving the report…\n", style="dim")
        else:
            text.append("Waiting for the next check…\n", style="dim")
        progress = self.query_one("#run-progress", Static)
        if not self.recent_results:
            progress.update(text)
            return

        text.append("\nRECENT OUTCOMES\n", style="bold cyan")
        table = report_table(separate_rows=False)
        table.add_column("Check", ratio=3, overflow="fold")
        table.add_column("Status", ratio=2, overflow="fold")
        for module in reversed(self.recent_results):
            table.add_row(
                Text(_display(module.key, 200), style="bold"),
                Text(module.status.value, style=status_style(module.status.value)),
            )
        progress.update(Group(text, table))

    def _finish(self, record: RunRecord | None, error: str | None) -> None:
        self.active_checks.clear()
        self.running = False
        self.finished = True
        self._sync_run_view()
        self._set_setup_disabled(True)
        if error is not None:
            self.refresh_bindings()
            self._log_activity(f"Run failed: {error}", style="bold red", error=True)
            self.query_one("#run-status", Static).update(f"Run failed: {safe_text(error)}")
            return
        assert record is not None
        self.record = record
        failed = {
            module.key
            for module in record.modules
            if module.status in {ModuleStatus.ERROR, ModuleStatus.INCOMPLETE}
        }
        candidates = tuple(
            entry for entry in self.plan.entries if entry.key in failed and _retryable(entry)
        )
        if candidates and self.plan.context is Context.LOCAL:
            offline = replace(self.plan, entries=candidates)
            available = merged_adapters(default_adapters(), offline, self.manifest, self.registry)
            self.retry_options = tuple(entry.key for entry in candidates if entry.key in available)
        self._log_activity(f"Run {record.status.value} · report saved", style="bold")
        self.refresh_bindings()
        verdict = record.verdict
        policy = f"Policy {verdict.status.value}" if verdict else "Policy not evaluated"
        self.query_one("#run-status", Static).update(
            f"Run {safe_text(record.status.value)} · {safe_text(policy)} · "
            f"stored as {safe_text(record.run_id)}"
        )
        self.query_one("#run-result", Static).update(render_run_result(record))

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        focused_id = self.focused.id if self.focused is not None else None
        # Bindings are re-checked while the screen is still composing or already closing, when
        # the baseline selector may not exist (yet or any more).
        selects = self.query("#run-baseline").results(Select)
        expanded = any(select.expanded for select in selects)
        if action == "setup_enter":
            return focused_id in {"run-repo", "run-base", "run-head"}
        if action == "setup_next":
            if focused_id == "run-baseline":
                return not expanded
            return focused_id in {"run-repo", "run-base", "run-head"}
        if action == "setup_previous":
            if focused_id == "run-baseline":
                return not expanded
            return focused_id in {"run-base", "run-head", "run-start"}
        if action == "back":
            return not expanded
        if action == "cancel_run":
            return self.running and not self.cancel_event.is_set()
        if action == "toggle_activity":
            return self.running or self.finished
        if action == "search_activity":
            return self.showing_activity and focused_id != "run-activity-filter"
        if action == "copy_activity":
            return (
                self.showing_activity
                and bool(self.activity)
                and focused_id != "run-activity-filter"
            )
        if action == "retry_check":
            return bool(self.retry_options) and not self.showing_activity
        if action == "results":
            return self.record is not None and not self.running
        if action == "history":
            return self.running or self.finished
        if action == "start_run":
            return self.ready and not self.running and not self.preparing and not self.finished
        return True

    def action_setup_enter(self) -> None:
        self.action_setup_next()

    def action_setup_next(self) -> None:
        focused_id = self.focused.id if self.focused is not None else None
        next_id = {
            "run-repo": "run-baseline",
            "run-baseline": "run-base",
            "run-base": "run-head",
            "run-head": "run-start",
        }.get(focused_id or "")
        if next_id is not None:
            self.query_one(f"#{next_id}").focus()

    def action_setup_previous(self) -> None:
        focused_id = self.focused.id if self.focused is not None else None
        previous_id = {
            "run-baseline": "run-repo",
            "run-base": "run-baseline",
            "run-head": "run-base",
            "run-start": "run-head",
        }.get(focused_id or "")
        if previous_id is not None:
            self.query_one(f"#{previous_id}").focus()

    def action_results(self) -> None:
        if self.record is not None and not self.running:
            self.app.push_screen(ResultsScreen(self.record, store=self.store))

    def action_retry_check(self) -> None:
        if self.retry_options and not self.showing_activity:
            self.app.push_screen(RetryCheckScreen(self.retry_options), self._open_retry)

    def _open_retry(self, key: str | None) -> None:
        if key is not None and key in self.retry_options:
            plan = _retry_plan(self.plan, key)
            self.app.push_screen(
                RunScreen(
                    plan,
                    self.manifest,
                    self.registry,
                    self.store,
                    checkout=self.checkout,
                    retry_key=key,
                )
            )

    def action_history(self) -> None:
        if self.running or self.finished:
            self.app.push_screen(HistoryScreen(self.store, self.plan.target_id))

    def action_cancel_run(self) -> None:
        if self.running and not self.cancel_event.is_set():
            self.cancel_event.set()
            self._log_activity("Cancellation requested", style="yellow")
            self.refresh_bindings()
            self._render_progress()
            self.query_one("#run-status", Static).update(
                "Cancellation requested; waiting for cleanup…"
            )

    def action_back(self) -> None:
        if not self.is_mounted:
            # Closing a screen whose widgets are still mounting leaves them half-built and
            # makes Textual's own Select fail. Go back once the screen has finished mounting.
            if not self._back_pending:
                self._back_pending = True
                self.call_later(self.action_back)
            return
        self._back_pending = False
        if self.app.screen is not self:
            return
        if self.showing_activity:
            self.action_toggle_activity()
        elif self.preparing:
            self.workers.cancel_group(self, "run-prepare")
            self.app.pop_screen()
        elif self.running:
            self.query_one("#run-status", Static).update(
                "Run is active. Press Ctrl+X to cancel, then wait for cleanup."
            )
        else:
            self.app.pop_screen()

    def on_unmount(self) -> None:
        self.workers.cancel_group(self, "run-setup")
        if self.running:
            self.cancel_event.set()
