"""Launch a local plan using the shared runner and run store."""

from __future__ import annotations

import threading
from contextlib import ExitStack
from pathlib import Path

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Footer, Header, Input, Static

from sarasec.config.schema import Manifest
from sarasec.core.adapter import default_adapters
from sarasec.core.executor import CommandPolicy
from sarasec.core.planner import Plan, PlanStatus
from sarasec.core.runner import execute_plan
from sarasec.core.store import Store
from sarasec.core.text import safe_text
from sarasec.findings.models import RunRecord
from sarasec.findings.redaction import redact
from sarasec.plugins.adapter import merged_adapters
from sarasec.plugins.registry import PluginRegistry
from sarasec.tui.findings import ResultsScreen


def run_local_plan(
    plan: Plan,
    manifest: Manifest,
    registry: PluginRegistry,
    store: Store,
    repo: Path,
    cancel: threading.Event,
) -> RunRecord:
    """Execute and persist a local plan, with the same lease lifecycle as the CLI."""
    if not repo.is_dir():
        raise ValueError("Choose an existing repository directory")
    if any(e.network_active and e.status is PlanStatus.PLANNED for e in plan.entries):
        raise ValueError("Network-enabled checks cannot be launched from this screen yet")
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
            on_start=on_start,
        )
        store.save_run(record)
        return record


class RunScreen(Screen[None]):
    """Collect a checkout path and run without blocking the terminal event loop."""

    BINDINGS = [
        Binding("escape", "back", "Back", priority=True),
        Binding("q", "back", "Back"),
        Binding("ctrl+x", "cancel_run", "Cancel run", priority=True),
        Binding("f", "results", "Results"),
    ]
    CSS = """
    #run-content { height: 1fr; padding: 0 1; }
    #run-intro, #run-status, #run-result { height: auto; }
    #run-repo { height: 3; }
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

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="run-content"):
            yield Static(
                f"LOCAL RUN — {safe_text(self.plan.target_id)} / {safe_text(self.plan.profile)}\n"
                f"Plan: {self.plan.digest}\n"
                "Enter the path to the checkout to analyze, then press Enter to start.\n"
                "The saved plan is used; session-only module drafts are excluded.\n"
                "Network-enabled checks cannot be launched here. Ctrl+X requests cancellation.",
                id="run-intro",
                markup=False,
            )
            yield Input(placeholder="Checkout directory (required)", id="run-repo")
            yield Static("No run started.", id="run-status", markup=False)
            yield Static("", id="run-result", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#run-repo", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if self.running or self.finished:
            return
        try:
            if not event.value.strip():
                raise ValueError("Enter a checkout directory")
            repo = Path(event.value.strip()).expanduser().resolve()
            if not repo.is_dir():
                raise ValueError("Choose an existing repository directory")
        except (OSError, RuntimeError, ValueError) as exc:
            status = self.query_one("#run-status", Static)
            status.update(f"Cannot start: {safe_text(str(exc))}")
            status.scroll_visible(animate=False)
            return
        self.running = True
        self.refresh_bindings()
        self.query_one("#run-repo", Input).disabled = True
        status = self.query_one("#run-status", Static)
        status.update("Running… Ctrl+X requests cancellation. Live progress is not available yet.")
        self.query_one("#run-content", VerticalScroll).focus()
        status.scroll_visible(animate=False)
        self.run_in_background(repo)

    @work(thread=True)
    def run_in_background(self, repo: Path) -> None:
        try:
            record = run_local_plan(
                self.plan, self.manifest, self.registry, self.store, repo, self.cancel_event
            )
        except Exception as exc:
            self.app.call_from_thread(self._finish, None, redact(str(exc), 300))
        else:
            self.app.call_from_thread(self._finish, record, None)

    def _finish(self, record: RunRecord | None, error: str | None) -> None:
        self.running = False
        self.finished = True
        if error is not None:
            self.refresh_bindings()
            self.query_one("#run-status", Static).update(f"Run failed: {safe_text(error)}")
            return
        assert record is not None
        self.record = record
        self.refresh_bindings()
        self.query_one("#run-status", Static).update(
            f"Run {safe_text(record.status.value)} · stored as {safe_text(record.run_id)}"
            " · Policy not evaluated"
        )
        lines = ["", "MODULE RESULTS"]
        for module in record.modules:
            note = f" — {safe_text(module.reason)}" if module.reason else ""
            lines.append(
                f"{safe_text(module.key)}: {safe_text(module.status.value)}"
                f" · {len(module.findings)} finding(s){note}"
            )
        lines.append("\nF: inspect results and findings · Esc: return to the plan.")
        self.query_one("#run-result", Static).update("\n".join(lines))

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "results":
            return self.record is not None and not self.running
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
