"""Inspect effective target settings and reach the existing typed editors."""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import Callable, Iterable
from pathlib import Path

from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Header, Static

from sarasec.config.loader import ConfigError
from sarasec.core.module_config import ModuleConfigurationState
from sarasec.core.store import StoreError
from sarasec.plugins.registry import PluginRegistry, RegistryError
from sarasec.tui.findings import clean
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.modules import ModuleDraft
from sarasec.tui.tables import report_table


def _settings_table(rows: Iterable[tuple[str, object]]) -> Table:
    table = report_table()
    table.add_column("Setting", ratio=4, overflow="fold", style="bold")
    table.add_column("Value", ratio=6, overflow="fold")
    for label, value in rows:
        table.add_row(Text(clean(label)), Text(clean(value), overflow="fold"))
    return table


def render_settings(
    state: ModuleConfigurationState, registry: PluginRegistry, path: Path, profile: str | None
) -> Group:
    manifest = state.effective.manifest
    target = manifest.target
    execution = manifest.execution
    network = manifest.network_tests
    revision = state.revisions[0].id if state.revisions and not state.recovery_reason else None
    local_source = f"Local revision {revision}" if revision is not None else "Repository manifest"

    title = Text(overflow="fold")
    title.append("TARGET SETTINGS  ", style="bold cyan")
    title.append(clean(target.id), style="bold")
    title.append("\n")
    title.append(clean(local_source), style="dim")
    if state.recovery_reason:
        title.append(f"\n{clean(state.recovery_reason)}", style="yellow")

    identity = _settings_table(
        (
            ("Repository", target.repository),
            ("Manifest", state.base.path),
            ("Local store", path),
            ("Baseline reference", target.baseline_ref),
            ("Languages", ", ".join(language.value for language in target.languages)),
            ("Components", ", ".join(sorted(target.components)) or "none declared"),
            ("Parallel checks", execution.max_parallel_checks),
        )
    )
    definitions = manifest.effective_profiles()
    if profile is not None and profile not in definitions:
        title.append("\nSelected profile no longer available. Press F5 on Targets.", style="yellow")
    profiles = report_table()
    profiles.add_column("Profile", ratio=4, overflow="fold")
    profiles.add_column("Selection", ratio=4, overflow="fold")
    profiles.add_column("Checks", width=6, justify="right")
    for name, members in sorted(definitions.items()):
        indicators = []
        if name == profile:
            indicators.append("selected")
        if name == execution.default_profile:
            indicators.append("default")
        profiles.add_row(
            Text(clean(name), style="bold"),
            Text(", ".join(indicators) or "—", overflow="fold"),
            Text(str(len(members))),
        )

    environments = ", ".join(env.value for env in network.allowed_environments) or "none"
    network_limits = _settings_table(
        (
            ("Manifest setting", execution.network),
            ("Configured environments", environments),
            ("Configured hosts", ", ".join(network.allowed_hosts) or "none"),
            ("Request ceiling", network.max_requests),
            ("Time ceiling", f"{network.max_duration_seconds} s"),
            ("Concurrency ceiling", network.max_concurrency),
        )
    )
    effective = ModuleDraft(manifest, registry)
    integrations = _settings_table(
        (
            ("CI artifact ingestion", manifest.integrations.ci_artifact_ingest.mode),
            ("GitHub feedback", manifest.integrations.github_feedback.mode),
            ("AI advice", effective.mode("assist.llm_review")[0]),
            ("PostHog signals", effective.mode("signals.posthog")[0]),
        )
    )
    return Group(
        title,
        identity,
        Text("\nPROFILES", style="bold cyan"),
        profiles,
        Text("\nNETWORK CONFIGURATION", style="bold cyan"),
        Text("The plan shows whether these settings permit an individual check.", style="dim"),
        network_limits,
        Text("\nINTEGRATIONS AND ADVICE", style="bold cyan"),
        integrations,
    )


class TargetSettingsScreen(Screen[None]):
    AUTO_FOCUS = "#target-settings"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("m", "edit_modules", "Modules"),
        Binding("p", "preview_plan", "Plan"),
        Binding("f5", "reload_settings", show=False),
    ]
    CSS = """
    #target-settings { height: 1fr; padding: 0 1; }
    #target-settings Static { height: auto; }
    """

    def __init__(
        self,
        load: Callable[[str | None], Group],
        edit: Callable[[], None],
        plan: Callable[[], None],
        selected_profile: Callable[[], str | None],
    ) -> None:
        super().__init__()
        self.load = load
        self.reload_after_edit = False
        self.loading = False
        self.edit = edit
        self.plan = plan
        self.selected_profile = selected_profile

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="target-settings"):
            yield Static("Loading settings…", id="target-settings-report", markup=False)
        yield ShortcutFooter(include_app_navigation=False, include_palette=True)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in {"edit_modules", "preview_plan", "reload_settings"}:
            return not self.loading
        return True

    def on_mount(self) -> None:
        self.action_reload_settings()

    def on_screen_resume(self) -> None:
        if self.reload_after_edit:
            self.reload_after_edit = False
            self.action_reload_settings()

    def action_reload_settings(self) -> None:
        if not self.loading:
            self.loading = True
            self.refresh_bindings()
            self._reload()

    @work(exclusive=True)
    async def _reload(self) -> None:
        report = self.query_one("#target-settings-report", Static)
        report.update("Loading settings…")
        try:
            content = await asyncio.to_thread(self.load, self.selected_profile())
        except (ConfigError, RegistryError, StoreError, OSError, sqlite3.Error) as exc:
            report.update(Text(f"Cannot load settings: {clean(exc)}", style="red"))
        else:
            report.update(content)
        finally:
            self.loading = False
            self.refresh_bindings()

    def action_edit_modules(self) -> None:
        if not self.loading:
            self.reload_after_edit = True
            self.edit()

    def action_preview_plan(self) -> None:
        if not self.loading:
            self.plan()

    def action_back(self) -> None:
        self.app.pop_screen()
