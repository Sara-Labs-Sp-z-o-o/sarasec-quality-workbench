"""Read-only plan preview backed by the shared planner."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Collection

from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.events import Resize
from textual.screen import ModalScreen, Screen
from textual.widgets import Header, OptionList, Static
from textual.widgets.option_list import Option

from sarasec.config.schema import Manifest
from sarasec.core.planner import Context, Plan, PlanError, PlanStatus
from sarasec.findings.redaction import REDACTED, redact
from sarasec.plugins.registry import PluginRegistry
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.tables import ResponsiveTable, report_table


def _safe(value: object) -> str:
    """Keep terminal control characters out of values from a manifest or registry."""
    return "".join(c if c.isprintable() else "�" for c in str(value))


def render_plan(
    plan: Plan, manifest: Manifest, available: Collection[str], *, compact: bool = False
) -> Group:
    """Render planner decisions and adapter availability without implying execution."""
    hosts = ", ".join(_safe(host) for host in manifest.network_tests.allowed_hosts) or "none"
    environments = ", ".join(
        _safe(env.value) for env in manifest.network_tests.allowed_environments
    )
    overview = Text()
    overview.append("PLAN PREVIEW\n", style="bold cyan")
    overview.append("Read-only · no checks will run\n", style="bold yellow")
    overview.append(
        "Uses the effective configuration, including saved local revisions.\n\n"
        if plan.context is Context.LOCAL
        else "Uses the repository manifest. Local revisions apply only to Local.\n\n"
    )
    overview.append("OVERVIEW\n", style="bold cyan")
    overview.append(
        f"  Target: {_safe(plan.target_id)}   Profile: {_safe(plan.profile)}"
        f"   Context: {_safe(plan.context)}\n"
    )
    overview.append("\nNETWORK\n", style="bold cyan")
    overview.append(
        f"  Setting: {_safe(plan.network)}   Allowlisted hosts: {hosts}\n"
        f"  Allowed environments: {environments or 'none'}\n"
    )
    overview.append("\nCHECKS\n", style="bold cyan")
    overview.append("  Planner decisions and adapter availability are separate.\n")

    table = report_table()
    table.add_column("Check", style="bold", ratio=4, overflow="fold")
    if compact:
        table.add_column("Details", ratio=6, overflow="fold")
    else:
        table.add_column("Mode (source)", ratio=3, overflow="fold")
        table.add_column("Planner decision", ratio=3, overflow="fold")
        table.add_column("Adapter", ratio=3, overflow="fold")
    for entry in plan.entries:
        check = Text(_safe(entry.key), style="bold")
        if entry.engine:
            check.append(f"\nEngine: {_safe(entry.engine)}", style="dim")
        if entry.network_active:
            check.append("\nNetwork-active", style="yellow")
        decision = Text(
            _safe(entry.status),
            style="red" if entry.status == PlanStatus.BLOCKED_NETWORK else "cyan",
        )
        if entry.reason:
            decision.append(f"\n{_safe(entry.reason)}", style="yellow")
        is_available = entry.key in available
        if entry.status is not PlanStatus.PLANNED:
            adapter = Text("not evaluated", style="dim")
        else:
            adapter = Text(
                "available" if is_available else "unavailable (no adapter)",
                style="green" if is_available else "yellow",
            )
        if compact:
            cell = Text(f"Mode: {_safe(entry.mode)} ({_safe(entry.mode_source)})\nPlan: ")
            cell.append_text(decision)
            cell.append("\nAdapter: ")
            cell.append_text(adapter)
            table.add_row(check, cell)
        else:
            table.add_row(
                check,
                Text(f"{_safe(entry.mode)}\n({_safe(entry.mode_source)})"),
                decision,
                adapter,
            )

    details = Text()
    for entry in plan.entries:
        if entry.network_preview is not None:
            from sarasec.plugins.network_preview import preview_lines

            details.append(f"\nHTTP REQUEST SCOPE · {_safe(entry.key)}\n", style="bold cyan")
            for line in preview_lines(entry.network_preview):
                details.append(f"  {_safe(line)}\n")
    if not plan.entries:
        details.append("This profile contains no checks; nothing would be verified.\n")
    details.append("\nINTEGRATIONS", style="bold cyan")
    details.append(" (independent of checks)\n")
    for key, mode in sorted(plan.integrations.items()):
        details.append(f"  {_safe(key)}: {_safe(mode)}\n")
    details.append("\nPLAN DETAILS\n", style="bold cyan")
    launch_hint = (
        "Press R to choose a checkout and launch this plan."
        if plan.context is Context.LOCAL
        else "Preview only. Choose Local to open run setup."
    )
    details.append(
        f"  Manifest digest: {_safe(plan.manifest_digest)}\n"
        f"  Plan digest: {_safe(plan.digest)}\n\n"
        f"{launch_hint}"
    )
    return Group(overview, table, details)


def _render_override(name: str, setting: object) -> str:
    label = redact(name, None)
    empty = f'{name} = ""'
    if redact(empty, None) != empty:
        return _safe(f"{label} = {REDACTED}")

    value: object
    if isinstance(setting, str):
        value = setting if redact(setting, None) == setting else REDACTED
    elif isinstance(setting, (list, tuple)):
        value = [
            item if isinstance(item, str) and redact(item, None) == item else REDACTED
            for item in setting
        ]
    elif isinstance(setting, (bool, int)):
        value = setting
    else:
        return _safe(f"{label} = {REDACTED}")
    return _safe(f"{label} = {json.dumps(value, ensure_ascii=False)}")


def render_plan_configuration(
    plan: Plan, manifest: Manifest, registry: PluginRegistry | None
) -> Group:
    """Explain configured inputs and plan provenance without inspecting the checkout."""
    target = manifest.target
    network = manifest.network_tests
    overview = Text(overflow="fold")
    overview.append("PLAN CONFIGURATION\n", style="bold cyan")
    overview.append(f"{_safe(plan.target_id)} · {_safe(plan.profile)} · {_safe(plan.context)}\n")
    inputs = Text(overflow="fold")
    languages = ", ".join(language.value for language in target.languages)
    inputs.append(f"Languages: {_safe(languages)}\n")
    for label, paths in (("Component", target.components), ("Artifact", target.artifacts)):
        for name, path in sorted(paths.items()):
            inputs.append(f"{label} {_safe(redact(name, None))}: {_safe(redact(path, None))}\n")
    inputs.append("Results show any measured coverage a check reports.\n", style="dim")
    inputs.append(
        f"Network ceilings: {network.max_requests} requests · "
        f"{network.max_duration_seconds} s · {network.max_concurrency} concurrent\n"
    )
    inputs.append("Configured limits apply when the runtime permits network access.\n", style="dim")

    def build(compact: bool) -> Table:
        table = report_table()
        table.add_column("Check configuration" if compact else "Check", ratio=3, overflow="fold")
        if not compact:
            table.add_column("Mode (source)", ratio=2, overflow="fold")
            table.add_column(
                "Planner", ratio=2, min_width=len(PlanStatus.BLOCKED_NETWORK), overflow="fold"
            )
            table.add_column("Configuration", ratio=5, overflow="fold")
        for entry in plan.entries:
            key = Text(_safe(entry.key), style="bold")
            mode = Text(_safe(entry.mode))
            mode.append(f" ({_safe(entry.mode_source)})", style="dim")
            decision = Text(
                _safe(entry.status),
                style="red" if entry.status == PlanStatus.BLOCKED_NETWORK else "cyan",
            )
            details = Text()
            if entry.engine:
                details.append("Engine: ", style="bold")
                details.append(f"{_safe(entry.engine)}\n")
            if entry.mode == "gate":
                threshold = manifest.policy.threshold_for(entry.key)
                details.append("Gate threshold:\n", style="bold")
                details.append(f"  {_safe(threshold.min_severity.value)} severity\n")
                details.append(f"  {_safe(threshold.min_confidence.value)} confidence\n")
            if entry.plugin is not None:
                details.append("Plugin version: ", style="bold")
                details.append(f"{_safe(entry.plugin.plugin_version)}\n")
                details.append("Configuration digest:\n", style="bold")
                details.append(f"{_safe(entry.plugin.config_digest)}\n")
            plugin_key: str | None
            if entry.plugin is not None:
                plugin_key = entry.plugin.check_id
            elif "/" in entry.key:
                plugin_key = entry.key
            else:
                plugin_key = registry.alias_owner(entry.key) if registry else None
            if plugin_key is not None:
                override = manifest.plugin_checks.get(plugin_key)
                if override is not None and override.settings:
                    if entry.plugin is None:
                        details.append("Override values unavailable without a validated check.\n")
                    else:
                        details.append("Configured overrides (redacted):\n", style="bold")
                        for name, setting in sorted(override.settings.items()):
                            details.append(f"{_render_override(name, setting)}\n")
            else:
                spec_group, _, spec_name = entry.key.partition(".")
                builtin = manifest.checks.get(spec_group, {}).get(spec_name)
                if builtin is not None:
                    for label, value in (
                        ("Source", builtin.source),
                        ("Provider", builtin.provider),
                    ):
                        if value is not None:
                            details.append(f"{label}: ", style="bold")
                            details.append(f"{_safe(redact(value, None))}\n")
            details.rstrip()
            if compact:
                key.append("\nMode: ", style="bold")
                key.append_text(mode)
                key.append("\nPlanner: ", style="bold")
                key.append_text(decision)
                if details:
                    key.append("\n")
                    key.append_text(details)
                table.add_row(key)
            else:
                table.add_row(key, mode, decision, details or Text("—", style="dim"))
        return table

    checks = (
        ResponsiveTable(build, compact_below=106)
        if plan.entries
        else Text("This profile contains no checks.", style="dim")
    )
    return Group(overview, inputs, checks)


class PlanConfigurationScreen(Screen[None]):
    AUTO_FOCUS = "#plan-configuration"
    BINDINGS = [Binding("escape", "back", "Back")]
    CSS = """
    #plan-configuration { height: 1fr; padding: 0 1; }
    #plan-configuration Static { height: auto; }
    """

    def __init__(self, plan: Plan, manifest: Manifest, registry: PluginRegistry | None) -> None:
        super().__init__()
        self.plan = plan
        self.manifest = manifest
        self.registry = registry

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="plan-configuration"):
            yield Static(
                render_plan_configuration(self.plan, self.manifest, self.registry),
                id="plan-configuration-report",
                markup=False,
            )
        yield ShortcutFooter(include_app_navigation=False, include_palette=True)

    def action_back(self) -> None:
        self.app.pop_screen()


class PlanContextScreen(ModalScreen[Context | None]):
    AUTO_FOCUS = "#plan-context-options"
    BINDINGS = [Binding("escape", "dismiss", "Back")]
    CSS = """
    PlanContextScreen { align: center middle; }
    #plan-context-picker { width: 48; max-width: 100%; height: auto; max-height: 100%;
                           border: solid $accent; background: $surface; padding: 0 1; }
    #plan-context-picker Static { height: auto; }
    #plan-context-options { height: auto; }
    """

    def __init__(self, active: Context) -> None:
        super().__init__()
        self.active = active

    def compose(self) -> ComposeResult:
        with Vertical(id="plan-context-picker"):
            yield Static(Text("PLAN CONTEXT", style="bold cyan"), markup=False)
            yield OptionList(
                Option("Local", id=Context.LOCAL.value),
                Option("Pull request", id=Context.PULL_REQUEST.value),
                Option("Scheduled", id=Context.SCHEDULED.value),
                Option("Manual", id=Context.MANUAL.value),
                id="plan-context-options",
            )
        yield ShortcutFooter(include_app_navigation=False)

    def on_mount(self) -> None:
        self.query_one(OptionList).highlighted = list(Context).index(self.active)

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_id is not None:
            self.dismiss(Context(event.option_id))


class PlanScreen(Screen[None]):
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("q", "back", "Back"),
        Binding("r", "launch", "Run"),
        Binding("c", "choose_context", "Context"),
        Binding("d", "configuration", "Config"),
    ]
    CSS = """
    #plan-content { height: 1fr; padding: 0 1; }
    #plan-text, #plan-context-error { height: auto; }
    #plan-context-status { height: auto; max-height: 3; padding: 0 1; }
    """

    def __init__(
        self,
        plan: Plan,
        manifest: Manifest,
        available: Collection[str],
        launch: Callable[[], None] | None = None,
        build_context: Callable[[Context], tuple[Plan, Manifest, Collection[str]]] | None = None,
        *,
        notice: tuple[str, str] | None = None,
        registry: PluginRegistry | None = None,
    ) -> None:
        super().__init__()
        self.plan = plan
        self.launch = launch
        self.build_context = build_context
        self.loading_context = False
        self.notice = notice
        self.registry = registry
        self.manifest = manifest
        self.available = available
        self.preview = render_plan(plan, manifest, available)

    def compose(self) -> ComposeResult:
        yield Header()
        status_message, detail = self.notice or ("", "")
        status = Static(
            Text(status_message, style="yellow"), id="plan-context-status", markup=False
        )
        status.display = bool(status_message)
        yield status
        with VerticalScroll(id="plan-content"):
            error = Static(Text(detail, style="yellow"), id="plan-context-error", markup=False)
            error.display = bool(detail)
            yield error
            yield Static(self.preview, id="plan-text", markup=False)
        yield ShortcutFooter(include_app_navigation=False, include_palette=True)

    def on_mount(self) -> None:
        self.query_one("#plan-content", VerticalScroll).focus()

    def on_resize(self, event: Resize) -> None:
        self._refresh_preview(event.size.width)

    def _refresh_preview(self, width: int) -> None:
        self.preview = render_plan(self.plan, self.manifest, self.available, compact=width < 90)
        self.query_one("#plan-text", Static).update(self.preview)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "launch":
            return (
                self.launch is not None
                and self.plan.context is Context.LOCAL
                and not self.loading_context
            )
        if action == "choose_context":
            return self.build_context is not None and not self.loading_context
        if action == "configuration":
            return not self.loading_context
        return True

    def action_configuration(self) -> None:
        if not self.loading_context:
            self.app.push_screen(PlanConfigurationScreen(self.plan, self.manifest, self.registry))

    def action_choose_context(self) -> None:
        if self.build_context is not None and not self.loading_context:
            self.app.push_screen(PlanContextScreen(self.plan.context), self._after_context)

    def _after_context(self, context: Context | None) -> None:
        if context is not None and context is not self.plan.context:
            self.loading_context = True
            self.refresh_bindings()
            self._change_context(context)

    @work(exclusive=True)
    async def _change_context(self, context: Context) -> None:
        assert self.build_context is not None
        status = self.query_one("#plan-context-status", Static)
        error = self.query_one("#plan-context-error", Static)
        content = self.query_one("#plan-content", VerticalScroll)
        error.display = False
        status.display = True
        status.update(f"Preparing {context.value} preview…")
        try:
            self.plan, self.manifest, self.available = await asyncio.to_thread(
                self.build_context, context
            )
        except PlanError as exc:
            status.update(Text(f"Cannot preview {context.value}.", style="red"))
            error.update(Text(_safe(exc), style="red", overflow="fold"))
            error.display = True
        else:
            status.display = False
            self._refresh_preview(self.size.width)
        finally:
            content.scroll_home(animate=False)
            self.loading_context = False
            self.refresh_bindings()

    def action_launch(self) -> None:
        if self.launch is not None and self.check_action("launch", ()):
            self.launch()

    def action_back(self) -> None:
        self.app.pop_screen()
