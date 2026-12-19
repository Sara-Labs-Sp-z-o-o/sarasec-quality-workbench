"""Keyboard-first interface backed by the shared target registry."""

import asyncio
import sqlite3
from dataclasses import replace
from functools import cached_property
from pathlib import Path

from rich.console import Group
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Header, Label, ListItem, ListView, Select, Static

from sarasec.config.loader import ConfigError, load_manifest
from sarasec.config.schema import Manifest
from sarasec.core.adapter import default_adapters
from sarasec.core.module_config import ModuleConfiguration, ModuleConfigurationState
from sarasec.core.planner import Context, Plan, PlanError, build_plan
from sarasec.core.store import Store, StoreError
from sarasec.plugins.adapter import merged_adapters
from sarasec.plugins.registry import PluginRegistry, RegistryError, load_registry
from sarasec.tui.advice import AdvicePreviewScreen
from sarasec.tui.coordinator import CoordinatorPreviewScreen
from sarasec.tui.diagnostics import DiagnosticsScreen
from sarasec.tui.export import ExportScreen, ReportPreviewScreen
from sarasec.tui.findings import (
    ComparisonChangesScreen,
    ComparisonScreen,
    FindingCountsScreen,
    FindingLocationScreen,
    FindingScreen,
    HistoryScreen,
    ResultsScreen,
)
from sarasec.tui.footer import ShortcutFooter, footer_fit_widths
from sarasec.tui.health import HealthConfirmationScreen
from sarasec.tui.models import RegistryTargetSource, Target, TargetSource
from sarasec.tui.modules import (
    DiffScreen,
    DiscardScreen,
    GateConfirmationScreen,
    ModulesScreen,
    ProfileChecksScreen,
    ProfileDefinitionScreen,
    RevisionScreen,
)
from sarasec.tui.overview import TargetOverviewScreen
from sarasec.tui.plan import PlanConfigurationScreen, PlanContextScreen, PlanScreen
from sarasec.tui.plugin_fields import PluginFieldsScreen
from sarasec.tui.posthog import PostHogPreviewScreen
from sarasec.tui.request_preview import RequestPreviewScreen
from sarasec.tui.run import RunScreen
from sarasec.tui.settings import TargetSettingsScreen, render_settings
from sarasec.tui.source_preview import SourcePreviewScreen
from sarasec.tui.tables import table_headings, table_row
from sarasec.tui.target_registration import TargetRegistrationScreen
from sarasec.tui.triage import TriageScreen
from sarasec.tui.waivers import WaiverProposalScreen


def safe_text(value: str) -> str:
    """Keep terminal control characters out of externally supplied text."""
    return "".join(c if c.isprintable() else "�" for c in value)


class HelpScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape", "dismiss", "Close"), Binding("question_mark", "dismiss", "Close")]
    CSS = """
    HelpScreen { align: center middle; }
    #help { width: 72; height: auto; max-width: 100%; max-height: 90%; padding: 1 2;
            border: solid $accent; background: $surface; }
    #help Static { height: auto; }
    #help .help-section { margin: 1 0 0 0; }
    """

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="help"):
            yield Static(Text("Help", style="bold"))
            yield self._shortcuts(
                "Navigation",
                (
                    ("↑ / ↓", "Move through controls or list items"),
                    ("Tab", "Next control (Shift+Tab goes back)"),
                    ("Enter", "Open, edit, select, or activate the focused control"),
                    ("Esc / ?", "Close Help; Esc goes back on other screens"),
                    ("Ctrl+P", "Command palette"),
                ),
            )
            yield self._shortcuts(
                "First run",
                (
                    ("Select", "On Targets, select a repository and choose a profile."),
                    ("M", "Review module modes. Save changes with Ctrl+S."),
                    ("P / R", "Preview the plan, then open run setup."),
                    ("Start", "Choose a checkout and activate Start run or press Ctrl+Enter."),
                    ("F", "Open results after the run."),
                    ("H", "Browse saved runs from Targets or the run monitor."),
                    ("Enter", "Inspect the selected finding."),
                    ("E", "Preview and export the stored run from Results or Finding Detail."),
                ),
            )
            yield self._shortcuts(
                "Targets",
                (
                    ("M / P", "Modules / plan preview"),
                    ("O / H", "Target overview / run history"),
                    ("S", "Inspect effective target settings"),
                    ("A", "Add an existing target manifest"),
                    ("F5", "Refresh the target registry"),
                    ("R", "Run selected target"),
                    ("F2", "Runtime and plugin diagnostics"),
                    ("Ctrl+Q", "Quit from any screen"),
                ),
            )
            yield self._shortcuts(
                "Settings and Plan",
                (
                    ("M / P", "Open Modules / Plan from Settings"),
                    ("F5", "Refresh effective settings when Settings is open"),
                    ("C", "Choose preview context from Plan"),
                    ("D", "Inspect configured inputs and check versions from Plan"),
                    ("R", "Open run setup from a Local plan"),
                ),
            )
            yield self._shortcuts(
                "Modules",
                (
                    ("D / V", "Preview and validate draft changes"),
                    ("F5", "Refresh recorded outcomes"),
                    ("B", "Edit checks in the selected profile"),
                    ("U", "Create a local profile or set the local default"),
                    ("Ctrl+S", "Save draft as a local revision"),
                    ("R", "Restore an earlier revision or discard the draft"),
                ),
            )
            yield self._shortcuts(
                "Run monitor",
                (
                    ("T", "Retry a failed offline check"),
                    ("Ctrl+X", "Request cancellation while a run is active"),
                ),
            )
            yield self._shortcuts(
                "Results",
                (
                    ("/", 'Search findings, for example path:"src/example file.py"'),
                    ("A", "Open advisory results"),
                    ("C", "Clear findings search"),
                    ("L", "Recorded source location and scanner details (Finding Detail)"),
                    ("C", "Copy coordinates (Location view)"),
                    ("S", "Preview committed source (Location view)"),
                    ("[ / ]", "Previous / next page"),
                    ("E", "Export the stored run"),
                    ("B / C", "Set reference / compare in History"),
                    ("F / R", "Finding counts / open reference in Compare"),
                    ("D", "Scanner and configuration changes in Compare"),
                ),
            )
            yield Static(Text("CLI equivalents", style="bold cyan"), classes="help-section")
            yield Static(
                "sarasec targets add <manifest>\n"
                "sarasec plan --target <id> --profile <profile> --dry-run\n"
                "sarasec run --target <id> --profile <profile> --repo <checkout>\n"
                "Add --only <check-key> to plan or run for single-check diagnostics.\n"
                "sarasec runs list --target <id>\n"
                "sarasec runs show <run-id> --json\n"
                "sarasec export --run-id <run-id> --format json --out <new-file>",
                id="help-cli",
                markup=False,
            )
            yield self._shortcuts(
                "Advisory integrations",
                (
                    ("Ctrl+R", "Preview the request from its plugin settings"),
                    ("V", "Switch between the request summary and JSON"),
                ),
            )
            yield Static(
                "sarasec signals posthog --project-id <id> --region <us-or-eu> fetches a "
                "sanitized snapshot for offline review.\n"
                "sarasec assist review --manifest <manifest> --repo <checkout> previews the "
                "configured model request. Model advice stays advisory.",
                markup=False,
            )

    @staticmethod
    def _shortcuts(title: str, rows: tuple[tuple[str, str], ...]) -> Static:
        content = Text(title, style="bold cyan")
        for key, action in rows:
            content.append(f"\n{key:<9}", style="bold")
            content.append(action)
        return Static(content, classes="help-section")

    def on_mount(self) -> None:
        self.query_one("#help", VerticalScroll).focus()


class WorkbenchApp(App[None]):
    TITLE = "SaraSec Quality Workbench"
    SUB_TITLE = "Targets"
    BINDINGS = [
        Binding("ctrl+q", "quit", "Quit", priority=True),
        Binding("question_mark", "help", "Help"),
        Binding("m", "modules", "Modules"),
        Binding("p", "plan", "Plan"),
        Binding("r", "run", "Run"),
        Binding("h", "history", "History"),
        Binding("o", "overview", "Overview"),
        Binding("s", "settings", "Settings"),
        Binding("f2", "diagnostics", "Diagnostics"),
        Binding("a", "add_target", "Add target"),
        Binding("f5", "refresh_targets", "Refresh"),
        Binding("down", "focus_run", show=False, priority=True),
        Binding("up", "focus_profile", show=False, priority=True),
    ]
    CSS = """
    Screen { layout: vertical; }
    #content { height: 1fr; padding: 1 2; }
    .heading { text-style: bold; margin-bottom: 1; }
    #status { height: auto; margin-bottom: 1; }
    #targets { height: 1fr; min-height: 3; scrollbar-size-vertical: 1; scrollbar-gutter: stable; }
    #target-columns { height: auto; padding-right: 1; display: none; }
    #targets ListItem { padding: 0; }
    #targets ListItem Label { width: 1fr; }
    #profile-label { margin-top: 1; }
    #profile { width: 100%; max-width: 32; }
    #selection { height: auto; margin-top: 1; }
    #run-target { margin-top: 1; }
    """

    @cached_property
    def footer_fit_widths(self) -> tuple[int, int]:
        screens = (
            AdvicePreviewScreen,
            ComparisonChangesScreen,
            ComparisonScreen,
            CoordinatorPreviewScreen,
            DiagnosticsScreen,
            DiffScreen,
            DiscardScreen,
            ExportScreen,
            FindingCountsScreen,
            FindingLocationScreen,
            FindingScreen,
            GateConfirmationScreen,
            HealthConfirmationScreen,
            HistoryScreen,
            ModulesScreen,
            PlanConfigurationScreen,
            PlanContextScreen,
            PlanScreen,
            PluginFieldsScreen,
            PostHogPreviewScreen,
            ProfileChecksScreen,
            ProfileDefinitionScreen,
            ReportPreviewScreen,
            RequestPreviewScreen,
            ResultsScreen,
            RevisionScreen,
            RunScreen,
            SourcePreviewScreen,
            TargetOverviewScreen,
            TargetRegistrationScreen,
            TargetSettingsScreen,
            TriageScreen,
            WaiverProposalScreen,
        )
        return footer_fit_widths(self, ((), *(screen.BINDINGS for screen in screens)))

    def __init__(self, target_source: TargetSource | None = None) -> None:
        super().__init__()
        self.target_source = target_source if target_source is not None else RegistryTargetSource()
        self.store = (
            self.target_source.store
            if isinstance(self.target_source, RegistryTargetSource)
            else Store()
        )
        self.targets: list[Target] = []
        self.selected_target: Target | None = None
        self._pending_registration: str | None = None
        self._targets_refreshing = False

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="content"):
            yield Static("Targets", classes="heading")
            yield Static("Loading targets…", id="status", markup=False)
            yield Static(
                table_row((3, 5, 2), *table_headings("Target", "Repository", "Status")),
                id="target-columns",
            )
            yield ListView(id="targets")
            yield Label("Profile for plan and run", id="profile-label")
            yield Select(
                [("standard", "standard")],
                allow_blank=False,
                type_to_search=False,
                id="profile",
                disabled=True,
            )
            yield Static(
                "Select a target, then press R to run or P to preview its plan.",
                id="selection",
                markup=False,
            )
            yield Button("Run selected target", id="run-target", disabled=True)
        yield ShortcutFooter(
            compact_actions={
                "plan",
                "run",
                "overview",
                "settings",
                "help",
                "quit",
                "command_palette",
            }
        )

    async def on_mount(self) -> None:
        await self._refresh_targets()

    async def _refresh_targets(self) -> None:
        target_list = self.query_one("#targets", ListView)
        status = self.query_one("#status", Static)
        registered_id = self._pending_registration
        status.update("Reading the target registry…")
        try:
            targets = await asyncio.to_thread(self.target_source.list_targets)
        except (OSError, RegistryError, sqlite3.Error, StoreError) as exc:
            prefix = f"Registered {safe_text(registered_id)}. " if registered_id else ""
            status.update(
                f"{prefix}Unable to load target registry: {safe_text(str(exc))}. Press F5 to retry."
            )
            return
        self._pending_registration = None
        previous_target = self.selected_target
        highlighted_id = registered_id or (previous_target.id if previous_target else None)
        preserve_selection = registered_id is None and previous_target in targets
        if not preserve_selection:
            self.selected_target = None
            self.query_one("#profile", Select).disabled = True
            self.query_one("#run-target", Button).disabled = True
            self.query_one("#selection", Static).update("Select a target to preview or run.")
        await target_list.clear()
        self.targets = targets
        self.query_one("#target-columns", Static).display = False
        if not self.targets:
            hint = (
                "Press A to add a manifest."
                if self._can_add_target()
                else "Add a manifest in the CLI."
            )
            status.update(f"No targets registered. {hint}")
            return
        self.query_one("#target-columns", Static).display = True
        rows = []
        for target in self.targets:
            row = table_row(
                (3, 5, 2),
                Text(safe_text(target.id), style="bold"),
                Text(safe_text(target.repository)),
                Text("Invalid", style="red") if target.error else Text("Ready", style="green"),
            )
            rows.append(ListItem(Label(row)))
        await target_list.extend(rows)
        if highlighted_id is not None:
            target_list.index = next(
                (index for index, target in enumerate(self.targets) if target.id == highlighted_id),
                None,
            )
        if not preserve_selection:
            target_list.screen.set_focus(target_list)
        if registered_id is not None:
            tip = (
                "Press Enter to select."
                if any(target.id == registered_id for target in self.targets)
                else "That target is no longer listed."
            )
            status.update(f"Registered {safe_text(registered_id)}. {tip}")
        else:
            status.update("Select a target. No scan will be started.")

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        index = event.index
        rows = event.list_view.children
        if not 0 <= index < min(len(rows), len(self.targets)) or rows[index] is not event.item:
            return
        target = self.targets[index]
        self.selected_target = target
        profile = self.query_one("#profile", Select)
        profile.disabled = bool(target.error) or not target.profiles
        if not profile.disabled:
            profile.set_options([(safe_text(name), name) for name in target.profiles])
            profile.value = target.default_profile
        details = f"{target.id} — {target.manifest_path}"
        if target.error:
            details += f" | Invalid: {target.error}"
        self.query_one("#selection", Static).update(safe_text(details))
        self.query_one("#run-target", Button).disabled = profile.disabled
        if not profile.disabled:
            profile.focus()
        self.screen.refresh_bindings()

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def _can_add_target(self) -> bool:
        return isinstance(self.target_source, RegistryTargetSource)

    def _target_added(self, target_id: str | None) -> None:
        if target_id is not None:
            self._pending_registration = target_id
            self.action_refresh_targets()

    def action_refresh_targets(self) -> None:
        if not self._targets_refreshing:
            self._targets_refreshing = True
            self.screen.refresh_bindings()
            self._refresh_targets_background()

    @work(exclusive=True)
    async def _refresh_targets_background(self) -> None:
        try:
            await self._refresh_targets()
        finally:
            self._targets_refreshing = False
            if self.screen_stack:
                self.screen_stack[0].refresh_bindings()

    def action_add_target(self) -> None:
        self.push_screen(TargetRegistrationScreen(self.store), self._target_added)

    def action_diagnostics(self) -> None:
        self.push_screen(DiagnosticsScreen(self.store))

    def action_overview(self) -> None:
        if self.selected_target is not None:
            self.push_screen(TargetOverviewScreen(self.store, self.selected_target))

    def action_history(self) -> None:
        if self.selected_target is None:
            self.query_one("#selection", Static).update("Select a target first.")
            return
        self.push_screen(HistoryScreen(self.store, self.selected_target.id))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "run-target":
            self.action_run()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if isinstance(self.screen, TargetRegistrationScreen) and self.screen.busy:
            if action in {"help", "command_palette"}:
                return False
        if self._targets_refreshing and action in {
            "history",
            "modules",
            "overview",
            "plan",
            "run",
            "settings",
        }:
            return False
        if action in {"add_target", "refresh_targets"}:
            return (
                self.screen is self.screen_stack[0]
                and not self._targets_refreshing
                and (action != "add_target" or self._can_add_target())
            )
        if action == "settings":
            return (
                self.screen is self.screen_stack[0]
                and self.selected_target is not None
                and not self.selected_target.error
            )
        if action == "diagnostics":
            return self.screen is self.screen_stack[0]
        if isinstance(self.screen, (DiagnosticsScreen, TargetRegistrationScreen)) and action in {
            "history",
            "modules",
            "overview",
            "plan",
            "run",
        }:
            return False
        if isinstance(
            self.screen,
            (
                AdvicePreviewScreen,
                CoordinatorPreviewScreen,
                FindingLocationScreen,
                PlanConfigurationScreen,
                PostHogPreviewScreen,
                ProfileChecksScreen,
                ProfileDefinitionScreen,
                RequestPreviewScreen,
                SourcePreviewScreen,
                TargetSettingsScreen,
            ),
        ):
            return action in {"command_palette", "focus_next", "focus_previous", "help", "quit"}
        if action == "overview":
            return self.selected_target is not None and not any(
                isinstance(screen, TargetOverviewScreen) for screen in self.screen_stack
            )
        if action == "run" and isinstance(self.screen, PlanScreen):
            return False
        if action == "history" and isinstance(self.screen, HistoryScreen):
            return False
        profile = next(iter(self.query("#profile").results(Select)), None)
        run_button = next(iter(self.query("#run-target").results(Button)), None)
        if profile is None or run_button is None:
            return False if action in ("focus_run", "focus_profile") else True
        if action == "focus_run":
            return self.focused is profile and not profile.expanded and not run_button.disabled
        if action == "focus_profile":
            return self.focused is run_button and not run_button.disabled
        return True

    async def action_quit(self) -> None:
        for screen in reversed(self.screen_stack):
            if (
                isinstance(
                    screen,
                    (ExportScreen, SourcePreviewScreen, TargetRegistrationScreen, TriageScreen),
                )
                and screen.defer_quit()
            ):
                return
        await super().action_quit()

    def action_focus_run(self) -> None:
        self.query_one("#run-target", Button).focus()

    def action_focus_profile(self) -> None:
        self.query_one("#profile", Select).focus()

    def _show_selection_error(self, message: str) -> None:
        home = self.screen_stack[0]
        if self.screen is home:
            home.query_one("#selection", Static).update(message)
        else:
            self.notify(message, severity="error")

    def action_settings(self) -> None:
        target = self.selected_target
        if target is None or target.error:
            self._show_selection_error("Select a valid target first.")
            return

        def selected_profile() -> str | None:
            value = self.screen_stack[0].query_one("#profile", Select).value
            return value if isinstance(value, str) else None

        def report(profile: str | None) -> Group:
            state, registry, _ = self._load_configuration(target, history=True)
            return render_settings(state, registry, self.store.path, profile)

        self.push_screen(
            TargetSettingsScreen(report, self.action_modules, self.action_plan, selected_profile)
        )

    def action_modules(self) -> None:
        selected = self._selected_configuration("modules")
        if selected is not None:
            state, registry, config = selected
            local = (config, state) if config is not None and config.local else None
            profile = self.screen_stack[0].query_one("#profile", Select).value
            self.push_screen(
                ModulesScreen(
                    state.effective.manifest,
                    registry,
                    local=local,
                    repository_manifest=state.base,
                    store=self.store,
                    profile=profile if isinstance(profile, str) else None,
                    on_saved=self._apply_profile_selection,
                )
            )

    def _apply_profile_selection(self, manifest: Manifest) -> None:
        target = self.selected_target
        if target is None or target.id != manifest.target.id:
            return
        updated = replace(
            target,
            profiles=tuple(sorted(manifest.effective_profiles())),
            default_profile=manifest.execution.default_profile,
        )
        if updated == target:
            return
        self.targets = [updated if entry.id == target.id else entry for entry in self.targets]
        self.selected_target = updated
        select = self.screen_stack[0].query_one("#profile", Select)
        previous = select.value
        select.set_options([(safe_text(name), name) for name in updated.profiles])
        select.value = (
            previous
            if previous in updated.profiles and previous != target.default_profile
            else updated.default_profile
        )

    def _load_configuration(
        self, target: Target, *, history: bool, recover: bool = False
    ) -> tuple[ModuleConfigurationState, PluginRegistry, ModuleConfiguration | None]:
        registry = load_registry(self.store)
        if isinstance(self.target_source, RegistryTargetSource):
            config = ModuleConfiguration(self.store, target.id, registry)
            state = config.load(history=history, recover=recover)
            if (state.base.manifest.target.repository, state.base.path) != (
                target.repository,
                Path(target.manifest_path).resolve(),
            ):
                raise ConfigError("Target registration changed. Press F5 on Targets.")
            return state, registry, config
        loaded = load_manifest(Path(target.manifest_path))
        if (loaded.manifest.target.id, loaded.manifest.target.repository) != (
            target.id,
            target.repository,
        ):
            raise ConfigError("Target identity changed; register this manifest again.")
        return ModuleConfigurationState(loaded, loaded, []), registry, None

    def _selected_configuration(
        self, destination: str
    ) -> tuple[ModuleConfigurationState, PluginRegistry, ModuleConfiguration | None] | None:
        target = self.selected_target
        if target is None or target.error:
            self._show_selection_error("Select a valid target first.")
            return None
        try:
            return self._load_configuration(
                target, history=destination == "modules", recover=destination == "plan"
            )
        except (ConfigError, RegistryError, StoreError, OSError, sqlite3.Error) as exc:
            verb = (
                "prepare" if isinstance(exc, RegistryError) and destination != "modules" else "open"
            )
            self._show_selection_error(f"Cannot {verb} {destination}: {safe_text(str(exc))}")
            return None

    def _selected_plan(
        self, destination: str
    ) -> tuple[ModuleConfigurationState, PluginRegistry, Plan] | None:
        selected = self._selected_configuration(destination)
        if selected is None:
            return None
        state, registry, _ = selected
        loaded = state.effective
        profile = self.screen_stack[0].query_one("#profile", Select).value
        if not isinstance(profile, str):
            self._show_selection_error("Select a profile first.")
            return None
        if profile not in loaded.manifest.effective_profiles():
            self._show_selection_error("Profile no longer available. Press F5 on Targets.")
            return None
        try:
            plan = build_plan(loaded.manifest, loaded.digest, profile, Context.LOCAL, registry)
        except PlanError as exc:
            self._show_selection_error(f"Cannot prepare {destination}: {safe_text(str(exc))}")
            return None
        return state, registry, plan

    def action_plan(self) -> None:
        selected = self._selected_configuration("plan")
        if selected is None:
            return
        state, registry, _ = selected
        profile = self.screen_stack[0].query_one("#profile", Select).value
        if not isinstance(profile, str):
            self._show_selection_error("Select a profile first.")
            return

        if (
            not state.recovery_reason
            and profile not in state.effective.manifest.effective_profiles()
        ):
            self._show_selection_error("Profile no longer available. Press F5 on Targets.")
            return

        def build_context(context: Context) -> tuple[Plan, Manifest, tuple[str, ...]]:
            if context is Context.LOCAL and state.recovery_reason:
                raise PlanError(
                    f"Open Modules to restore a local revision. {state.recovery_reason}"
                )
            loaded = state.effective if context is Context.LOCAL else state.base
            if context is not Context.LOCAL and profile not in loaded.manifest.effective_profiles():
                raise PlanError(
                    f"Profile {profile!r} is unavailable in the repository manifest. "
                    "Choose a repository profile on Targets."
                )
            preview = build_plan(loaded.manifest, loaded.digest, profile, context, registry)
            available = tuple(
                merged_adapters(default_adapters(), preview, loaded.manifest, registry)
            )
            return preview, loaded.manifest, available

        try:
            local, manifest, available = build_context(Context.LOCAL)
        except PlanError as exc:
            try:
                preview, manifest, available = build_context(Context.PULL_REQUEST)
            except PlanError as repository_error:
                self._show_selection_error(
                    f"Cannot prepare plan. Local: {safe_text(str(exc))}. "
                    f"Pull request: {safe_text(str(repository_error))}"
                )
                return
            self.push_screen(
                PlanScreen(
                    preview,
                    manifest,
                    available,
                    build_context=build_context,
                    notice=("Local plan unavailable.", safe_text(str(exc))),
                    registry=registry,
                )
            )
            return

        def launch() -> None:
            self.push_screen(RunScreen(local, manifest, registry, self.store))

        def select_context(context: Context) -> tuple[Plan, Manifest, tuple[str, ...]]:
            if context is Context.LOCAL:
                return local, manifest, available
            return build_context(context)

        self.push_screen(
            PlanScreen(local, manifest, available, launch, select_context, registry=registry)
        )

    def action_run(self) -> None:
        if self._targets_refreshing:
            self._show_selection_error("Wait for Targets to finish refreshing.")
            return
        selected = self._selected_plan("run")
        if selected is None:
            return
        state, registry, plan = selected
        self.push_screen(RunScreen(plan, state.effective.manifest, registry, self.store))
