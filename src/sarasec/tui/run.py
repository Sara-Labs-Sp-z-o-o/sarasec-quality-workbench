"""Launch a local plan, apply shared policy, and persist the evaluated run."""

from __future__ import annotations

import asyncio
import sqlite3
import threading
from contextlib import ExitStack
from pathlib import Path

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Footer, Header, Input, Label, Select, Static

from sarasec.baseline.load import BaselineError, check_target, verified
from sarasec.config.schema import Manifest
from sarasec.core.adapter import default_adapters
from sarasec.core.executor import CommandPolicy
from sarasec.core.planner import Plan, PlanStatus
from sarasec.core.runner import execute_plan
from sarasec.core.store import Store, StoreError
from sarasec.core.text import safe_text
from sarasec.findings.models import RunRecord
from sarasec.findings.redaction import redact
from sarasec.plugins.adapter import merged_adapters
from sarasec.plugins.registry import PluginRegistry
from sarasec.policy.engine import evaluate
from sarasec.tui.findings import ResultsScreen


def _display(value: object, limit: int = 1000) -> str:
    """Redact stored or scanner-derived text before rendering it in the terminal."""
    return safe_text(redact(str(value), limit))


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
) -> RunRecord:
    """Execute, evaluate and persist a local plan using shared backend services."""
    if not repo.is_dir():
        raise ValueError("Choose an existing repository directory")
    if any(e.network_active and e.status is PlanStatus.PLANNED for e in plan.entries):
        raise ValueError("Network-enabled checks cannot be launched from this screen yet")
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
        )
        record = evaluate(record, manifest, baseline=baseline, baseline_source=baseline_source)
        store.save_run(record)
        return record


class RunScreen(Screen[None]):
    """Collect run settings and execute off the terminal event loop."""

    BINDINGS = [
        Binding("escape", "back", "Back", priority=True),
        Binding("q", "back", "Back"),
        Binding("ctrl+x", "cancel_run", "Cancel run", priority=True),
        Binding("ctrl+enter", "start_run", "Start", priority=True),
        Binding("f", "results", "Results"),
    ]
    CSS = """
    #run-content { height: 1fr; padding: 0 1; }
    #run-intro, #run-status, #run-result, #run-baseline-info { height: auto; }
    #run-repo, #run-head, #run-base { height: 3; }
    #run-baseline { width: 100%; }
    #run-start { margin-top: 1; }
    """

    def __init__(
        self, plan: Plan, manifest: Manifest, registry: PluginRegistry, store: Store
    ) -> None:
        super().__init__()
        self.plan = plan
        self.manifest = manifest
        self.registry = registry
        self.store = store
        self.cancel_event = threading.Event()
        self.running = False
        self.finished = False
        self.record: RunRecord | None = None
        self.baselines: dict[str, RunRecord] = {}

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="run-content"):
            yield Static(
                f"LOCAL RUN — {safe_text(self.plan.target_id)} / {safe_text(self.plan.profile)}\n"
                f"Plan: {self.plan.digest}\n"
                "The saved plan is used; session-only module drafts are excluded.\n"
                "Network-enabled checks cannot be launched here. Ctrl+X requests cancellation.\n"
                "Optional baseline comparison uses a verified stored run for this target. "
                "Line diffs and rename maps are CLI-only.",
                id="run-intro",
                markup=False,
            )
            yield Label("Checkout directory", id="run-repo-label")
            yield Input(placeholder="Required", id="run-repo")
            yield Label("Baseline report (optional)", id="run-baseline-label")
            yield Select(
                [("No baseline · evaluate without comparison", "")],
                allow_blank=False,
                value="",
                id="run-baseline",
            )
            yield Static("Loading verified runs…", id="run-baseline-info", markup=False)
            yield Label("Base revision (required when a baseline is selected)", id="run-base-label")
            yield Input(placeholder="Revision recorded by the selected baseline", id="run-base")
            yield Label("Head revision (optional)", id="run-head-label")
            yield Input(placeholder="Revision being analyzed", id="run-head")
            yield Button("Start run", variant="primary", id="run-start")
            yield Static(
                "Ready. Review settings, then activate Start run.", id="run-status", markup=False
            )
            yield Static("", id="run-result", markup=False)
        yield Footer()

    async def on_mount(self) -> None:
        self.query_one("#run-repo", Input).focus()
        choices, self.baselines, info = await asyncio.to_thread(self._read_baselines)
        if not self.is_attached:
            return
        self.query_one("#run-baseline", Select).set_options(choices)
        self.query_one("#run-baseline-info", Static).update(info)

    def _read_baselines(self) -> tuple[list[tuple[str, str]], dict[str, RunRecord], str]:
        choices: list[tuple[str, str]] = [("No baseline · evaluate without comparison", "")]
        baselines: dict[str, RunRecord] = {}
        try:
            rows = self.store.list_runs(target_id=self.plan.target_id, limit=20)
            for run_id, target_id, status, started_at in rows:
                try:
                    record = self.store.get_run(run_id)
                    if record is None or target_id != self.plan.target_id:
                        continue
                    record = verified(record)
                    check_target(record, self.plan.target_id, self.manifest.target.repository)
                except (BaselineError, StoreError, sqlite3.Error, OSError, ValueError):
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
        except (StoreError, sqlite3.Error, OSError) as exc:
            info = f"Could not load stored runs: {_display(exc)}"
        return choices, baselines, info

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id != "run-baseline":
            return
        self._update_baseline_info()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "run-base":
            self._update_baseline_info()

    def _update_baseline_info(self) -> None:
        selected = self.query_one("#run-baseline", Select).value
        run_id = str(selected) if selected else ""
        base_input = self.query_one("#run-base", Input)
        if not run_id:
            self.query_one("#run-baseline-info", Static).update(
                "No baseline selected. Gate findings that cannot be compared may make the run "
                "incomplete."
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
        self.query_one("#run-baseline-info", Static).update(info)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "run-start":
            self.action_start_run()

    def action_start_run(self) -> None:
        if self.running or self.finished:
            return
        try:
            repo_value = self.query_one("#run-repo", Input).value.strip()
            if not repo_value:
                raise ValueError("Enter a checkout directory")
            repo = Path(repo_value).expanduser().resolve()
            if not repo.is_dir():
                raise ValueError("Choose an existing repository directory")
            baseline_id = self.query_one("#run-baseline", Select).value
            baseline: RunRecord | None = None
            source: str | None = None
            base_sha = self.query_one("#run-base", Input).value.strip() or None
            head_sha = self.query_one("#run-head", Input).value.strip() or None
            if baseline_id:
                run_id = str(baseline_id)
                stored = self.store.get_run(run_id)
                if stored is None:
                    raise BaselineError("Selected baseline is no longer available")
                baseline = verified(stored)
                check_target(baseline, self.plan.target_id, self.manifest.target.repository)
                if baseline.head_sha is None:
                    raise BaselineError(
                        "Selected baseline does not record a revision; choose another run"
                    )
                if not base_sha:
                    raise BaselineError("Enter the base revision scanned by the selected baseline")
                if baseline.head_sha != base_sha:
                    raise BaselineError(
                        f"Base revision must match selected baseline {baseline.head_sha[:12]}"
                    )
                source = f"run {run_id}"
        except (OSError, RuntimeError, ValueError, StoreError, BaselineError) as exc:
            self.query_one("#run-status", Static).update(
                f"Cannot start: {safe_text(redact(str(exc), 300))}"
            )
            self.query_one("#run-status", Static).scroll_visible(animate=False)
            return
        self.running = True
        self.refresh_bindings()
        self._set_setup_disabled(True)
        self.query_one("#run-status", Static).update(
            "Running… Ctrl+X requests cancellation. Live progress is not available yet."
        )
        self.query_one("#run-content", VerticalScroll).focus()
        self.query_one("#run-status", Static).scroll_visible(animate=False)
        self.run_in_background(repo, baseline, source, head_sha, base_sha)

    def _set_setup_disabled(self, disabled: bool) -> None:
        for selector in ("#run-repo", "#run-baseline", "#run-base", "#run-head", "#run-start"):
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
    ) -> None:
        try:
            record = run_local_plan(
                self.plan,
                self.manifest,
                self.registry,
                self.store,
                repo,
                self.cancel_event,
                baseline=baseline,
                baseline_source=baseline_source,
                head_sha=head_sha,
                base_sha=base_sha,
            )
        except Exception as exc:
            self.app.call_from_thread(self._finish, None, redact(str(exc), 300))
        else:
            self.app.call_from_thread(self._finish, record, None)

    def _finish(self, record: RunRecord | None, error: str | None) -> None:
        self.running = False
        self.finished = True
        self._set_setup_disabled(True)
        if error is not None:
            self.refresh_bindings()
            self.query_one("#run-status", Static).update(f"Run failed: {safe_text(error)}")
            return
        assert record is not None
        self.record = record
        self.refresh_bindings()
        verdict = record.verdict
        policy = f"Policy {verdict.status.value}" if verdict else "Policy not evaluated"
        self.query_one("#run-status", Static).update(
            f"Run {safe_text(record.status.value)} · {safe_text(policy)} · "
            f"stored as {safe_text(record.run_id)}"
        )
        lines = ["", "MODULE RESULTS"]
        for module in record.modules:
            note = f" — {_display(module.reason)}" if module.reason else ""
            lines.append(
                f"{_display(module.key, 300)}: {_display(module.status.value, 100)}"
                f" · {len(module.findings)} finding(s){note}"
            )
        if verdict is not None:
            lines.append("")
            lines.append(
                f"POLICY: {safe_text(verdict.status.value)} · "
                f"Baseline: {safe_text(verdict.baseline.state)}"
            )
            if verdict.baseline.reason:
                lines.append(f"Baseline detail: {_display(verdict.baseline.reason)}")
            for reason in verdict.incomplete:
                lines.append(f"Incomplete: {_display(reason)}")
        lines.append("\nF: inspect results and findings · Esc: return to the plan.")
        self.query_one("#run-result", Static).update("\n".join(lines))

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "results":
            return self.record is not None and not self.running
        if action == "start_run":
            return not self.running and not self.finished
        return True

    def action_results(self) -> None:
        if self.record is not None and not self.running:
            self.app.push_screen(ResultsScreen(self.record))

    def action_cancel_run(self) -> None:
        if self.running:
            self.cancel_event.set()
            self.query_one("#run-status", Static).update(
                "Cancellation requested; waiting for cleanup…"
            )

    def action_back(self) -> None:
        if self.running:
            self.query_one("#run-status", Static).update(
                "Run is active. Press Ctrl+X to cancel, then wait for cleanup."
            )
        else:
            self.app.pop_screen()

    def on_unmount(self) -> None:
        if self.running:
            self.cancel_event.set()
