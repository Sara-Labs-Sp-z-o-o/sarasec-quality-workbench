"""Session-only module configuration preview using the shared schema."""

from __future__ import annotations

import difflib
import json
from collections.abc import Callable
from copy import deepcopy

from pydantic import ValidationError
from rich.highlighter import JSONHighlighter
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.events import Resize
from textual.screen import ModalScreen, Screen
from textual.widgets import DataTable, Header, Input, Static

from sarasec.config.schema import Manifest
from sarasec.core.modules import INTEGRATION_NETWORK, INTEGRATIONS, MODULES, MODULES_BY_KEY
from sarasec.core.planner import Context, PlanError, build_plan, effective_module
from sarasec.core.text import safe_text
from sarasec.plugins.config import CheckConfigError, effective_check_config
from sarasec.plugins.registry import PluginRegistry, RegisteredCheck
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.tables import COMPACT_TABLE_WIDTH, table_headings


class ModuleDraft:
    """Validated, in-memory changes; no manifest or CI policy is written."""

    def __init__(self, manifest: Manifest, registry: PluginRegistry | None = None) -> None:
        self.registry = registry or PluginRegistry()
        self.original = manifest.model_dump(mode="json")
        self.data = deepcopy(self.original)
        self.explicit_integrations = frozenset(manifest.integrations.model_fields_set)

    def manifest(self) -> Manifest:
        return Manifest.model_validate(self.data)

    def mode(self, key: str) -> tuple[str, str]:
        manifest = self.manifest()
        if key.startswith("integrations."):
            name = key.split(".", 1)[1]
            mode = getattr(manifest.integrations, name).mode
            changed = self.data["integrations"][name] != self.original["integrations"][name]
            source = "manifest" if name in self.explicit_integrations else "default"
            return mode, "draft" if changed else source
        if "/" in key:
            check = self.registry.check(key)
            config = manifest.plugin_checks.get(key)
            mode = config.mode if config else (check.check.default_mode.value if check else "audit")
            changed = self.data["plugin_checks"].get(key) != self.original["plugin_checks"].get(key)
            return mode, "draft" if changed else "manifest" if config else "default"
        spec = MODULES_BY_KEY[key]
        mode, source, _, _ = effective_module(manifest, spec)
        owner = self.registry.alias_owner(key)
        config = manifest.plugin_checks.get(owner) if owner else None
        if config and key.split(".", 1)[1] not in manifest.checks.get(spec.group, {}):
            changed = self.data["plugin_checks"].get(owner) != self.original["plugin_checks"].get(
                owner
            )
            return config.mode, "draft" if changed else "manifest"
        original_checks = self.original["checks"].get(spec.group, {})
        current_checks = self.data["checks"].get(spec.group, {})
        if current_checks.get(spec.name) != original_checks.get(spec.name):
            source = "draft"
        return mode.value, source

    def cycle(self, key: str) -> None:
        proposed = deepcopy(self.data)
        current, _ = self.mode(key)
        if key.startswith("integrations."):
            name = key.split(".", 1)[1]
            proposed["integrations"][name]["mode"] = "off" if current == "on" else "on"
        elif "/" in key:
            registered = self.registry.check(key)
            if registered is None:
                raise ValueError("Plugin descriptor is unavailable")
            allowed = [mode.value for mode in registered.check.modes]
            config = proposed["plugin_checks"].setdefault(key, {"mode": current, "settings": {}})
            config["mode"] = (
                allowed[(allowed.index(current) + 1) % len(allowed)]
                if current in allowed
                else "off"
            )
        else:
            spec = MODULES_BY_KEY[key]
            allowed = [mode.value for mode in spec.allowed_modes]
            registered = self.registry.check(key)
            if registered is not None:
                allowed = [
                    mode for mode in allowed if mode in {m.value for m in registered.check.modes}
                ]
            if not allowed:
                raise ValueError("No mode is supported by both the module and plugin")
            new_mode = (
                allowed[(allowed.index(current) + 1) % len(allowed)]
                if current in allowed
                else "off"
            )
            group = proposed["checks"].setdefault(spec.group, {})
            config = group.setdefault(spec.name, {"mode": current})
            config["mode"] = new_mode
        self.data = Manifest.model_validate(proposed).model_dump(mode="json")

    def registered(self, key: str) -> RegisteredCheck | None:
        return self.registry.check(key)

    def set_plugin_settings(self, key: str, settings: dict[str, object]) -> None:
        registered = self.registered(key)
        if registered is None:
            raise ValueError("Plugin descriptor is unavailable")
        if not registered.available:
            raise ValueError("Plugin package is unavailable; settings cannot be validated")
        effective_check_config(registered.check_id, registered.check, settings)
        proposed = deepcopy(self.data)
        if registered.check_id not in proposed["plugin_checks"]:
            # Adding plugin settings must not silently change an aliased built-in mode.
            for alias in registered.check.aliases:
                spec = MODULES_BY_KEY[alias]
                existing = proposed["checks"].get(spec.group, {}).get(spec.name)
                current, _ = self.mode(alias)
                if existing is None and current != registered.check.default_mode.value:
                    proposed["checks"].setdefault(spec.group, {})[spec.name] = {"mode": current}
        config = proposed["plugin_checks"].setdefault(
            registered.check_id, {"mode": registered.check.default_mode.value, "settings": {}}
        )
        config["settings"] = settings
        self.data = Manifest.model_validate(proposed).model_dump(mode="json")

    def validate(self) -> None:
        manifest = self.manifest()
        for key, config in manifest.plugin_checks.items():
            if config.mode == "off":
                continue
            registered = self.registry.check(key)
            if registered is None or not registered.available:
                raise ValueError(f"{key}: plugin is unavailable")
            if config.mode not in {mode.value for mode in registered.check.modes}:
                raise ValueError(f"{key}: mode {config.mode!r} is not allowed")
            try:
                effective_check_config(key, registered.check, config.settings)
            except CheckConfigError as exc:
                raise ValueError("; ".join((str(exc), *exc.problems))) from exc
        for profile in manifest.effective_profiles():
            try:
                build_plan(manifest, "0" * 64, profile, Context.LOCAL, self.registry)
            except PlanError as exc:
                raise ValueError(f"{profile}: {exc}") from exc

    def reset(self) -> None:
        self.data = deepcopy(self.original)

    def diff(self) -> str:
        before = json.dumps(self.original, indent=2, sort_keys=True).splitlines()
        after = json.dumps(self.data, indent=2, sort_keys=True).splitlines()
        return "\n".join(
            difflib.unified_diff(before, after, "original", "session draft", lineterm="")
        )


def format_diff(diff: str) -> Text:
    """Render JSON tokens over muted diff backgrounds, preserving unified diff markers."""
    result = Text()
    highlight = JSONHighlighter()
    token_colors = {
        "json.key": "#9cdcfe",
        "json.str": "#ce9178",
        "json.number": "#b5cea8",
        "json.bool_true": "#569cd6",
        "json.bool_false": "#569cd6",
        "json.null": "#569cd6",
    }
    for line in diff.splitlines(keepends=True):
        if line.startswith(("---", "+++")):
            result.append(line, style="bold #d4d4d4")
        elif line.startswith("@@"):
            result.append(line, style="#569cd6")
        elif line.startswith(("+", "-", " ")):
            marker = line[0]
            background = {"+": "#1b2d20", "-": "#351f22"}.get(marker, "#1e1e1e")
            marker_style = {
                "+": "bold #b5cea8 on #355c3b",
                "-": "bold #f1aaaa on #783c3f",
            }.get(marker, "#d4d4d4 on #1e1e1e")
            result.append(marker, style=marker_style)
            body = Text(line[1:], style=f"#d4d4d4 on {background}")
            for span in highlight(line[1:]).spans:
                color = token_colors.get(str(span.style))
                if color:
                    body.stylize(color, span.start, span.end)
            result.append_text(body)
        else:
            result.append(line, style="#d4d4d4")
    return result


class DiffScreen(ModalScreen[None]):
    BINDINGS = [
        Binding("escape", "dismiss", "Back"),
        Binding("q", "dismiss", "Back"),
        Binding("r", "rollback", "Rollback"),
    ]
    CSS = """
    DiffScreen { align: center middle; }
    #diff-box { width: 95%; height: 90%;
                border: solid $accent; background: #1e1e1e; }
    #diff-text { height: auto; padding: 1; background: #1e1e1e; }
    """

    def __init__(self, diff: str, rollback: Callable[[bool | None], None] | None = None) -> None:
        super().__init__()
        self.diff = diff
        self.rollback = rollback

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="diff-box"):
            yield Static(
                format_diff(self.diff)
                if self.diff
                else "No session changes yet. Press Space on a module, or edit plugin settings.",
                id="diff-text",
                markup=False,
            )
        yield ShortcutFooter()

    def action_rollback(self) -> None:
        if not self.diff or self.rollback is None:
            return
        self.app.push_screen(DiscardScreen("Roll back session changes?"), self._after_rollback)

    def _after_rollback(self, confirm: bool | None) -> None:
        if not confirm or self.rollback is None:
            return
        self.rollback(True)
        self.diff = ""
        self.query_one("#diff-text", Static).update(
            "Session changes rolled back. No files changed."
        )


class DiscardScreen(ModalScreen[bool]):
    BINDINGS = [
        Binding("y", "confirm", "Discard"),
        Binding("escape", "cancel", "Keep editing"),
        Binding("n", "cancel", "Keep editing"),
        Binding("q", "cancel", "Keep editing"),
    ]
    CSS = """
    DiscardScreen { align: center middle; }
    #discard { width: 60; height: auto; padding: 1 2; border: solid $accent; background: $surface; }
    """

    def __init__(self, message: str = "Discard session changes?") -> None:
        super().__init__()
        self.message = message

    def compose(self) -> ComposeResult:
        yield Static(f"{self.message} Y: confirm  |  N or Esc: keep editing", id="discard")
        yield ShortcutFooter()

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)


class PluginSettingsScreen(ModalScreen[dict[str, object] | None]):
    """Inspect a plugin check and edit its session settings as JSON."""

    BINDINGS = [Binding("escape", "cancel", "Back")]
    CSS = """
    PluginSettingsScreen { align: center middle; }
    #plugin-box { width: 95%; height: 90%; border: solid $accent; background: $surface; }
    #plugin-heading { height: 1; padding: 0 1; text-style: bold; color: $accent; }
    #plugin-scroll { height: 1fr; min-height: 1; }
    #plugin-details { height: auto; padding: 0 1; }
    #plugin-settings { height: 3; }
    #plugin-message { height: auto; max-height: 2; padding: 0 1; }
    """

    def __init__(self, registered: RegisteredCheck, settings: dict[str, object]) -> None:
        super().__init__()
        self.registered = registered
        self.settings = settings

    def compose(self) -> ComposeResult:
        check, plugin = self.registered.check, self.registered.plugin

        def safe(value: object) -> str:
            return "".join(c if c.isprintable() else "�" for c in str(value))

        details = Text()

        def section(title: str) -> None:
            details.append(f"\n{title}\n", style="bold cyan")

        def row(label: str, value: object) -> None:
            details.append(f"  {label:<12}", style="dim")
            details.append(f"{safe(value)}\n")

        section("CHECK")
        row("Plugin", f"{plugin.plugin_id} {plugin.version}")
        row("Check ID", self.registered.check_id)
        row("Status", plugin.availability.value)
        if plugin.reason:
            row("Reason", plugin.reason)
        row("Host API", plugin.descriptor.host_api if plugin.descriptor else "unknown")
        row("Aliases", ", ".join(check.aliases) or "none")
        row("Modes", ", ".join(mode.value for mode in check.modes))
        row("Contexts", ", ".join(context.value for context in check.contexts) or "none")
        row(
            "Network",
            "requested (the manifest decides; not launched from the TUI)"
            if check.permissions.network
            else "not requested",
        )
        row("Entrypoint", check.entrypoint.script if check.entrypoint else "none")
        if check.description:
            details.append(f"\n{safe(check.description)}\n")
        section("SETTINGS")
        if not check.config.options:
            details.append("  No settings declared.\n")
        for name, option in check.config.options.items():
            details.append(f"\n  {safe(name)}", style="bold")
            details.append(f"  ·  {safe(option.type.replace('_', ' '))}", style="cyan")
            default = "required" if option.default is None else json.dumps(option.default)
            details.append(f"  ·  default: {safe(default)}\n", style="dim")
            constraints = option.model_dump(mode="json", exclude={"type", "description", "default"})
            if constraints:
                readable = ", ".join(
                    f"{key.replace('_', ' ')}: {value}" for key, value in constraints.items()
                )
                details.append(f"    {safe(readable)}\n", style="dim")
            if option.description:
                details.append(f"    {safe(option.description)}\n")

        with Vertical(id="plugin-box"):
            yield Static(safe(check.title), id="plugin-heading", markup=False)
            with VerticalScroll(id="plugin-scroll"):
                yield Static(details, id="plugin-details", markup=False)
            yield Input(
                value=json.dumps(self.settings, ensure_ascii=True),
                id="plugin-settings",
                placeholder="Settings as JSON",
            )
            yield Static(
                "Enter: apply draft  |  Tab: browse details  |  Esc: back",
                id="plugin-message",
                markup=False,
            )
        yield ShortcutFooter()

    def on_mount(self) -> None:
        self.query_one(Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        try:
            settings = json.loads(event.value)
            if not isinstance(settings, dict) or not all(isinstance(k, str) for k in settings):
                raise ValueError("Settings must be a JSON object with string keys")
            if not self.registered.available:
                raise ValueError("Plugin package is unavailable; settings cannot be validated")
            effective_check_config(self.registered.check_id, self.registered.check, settings)
        except (ValueError, CheckConfigError) as exc:
            problem = (
                "; ".join((str(exc), *exc.problems))
                if isinstance(exc, CheckConfigError)
                else str(exc)
            )
            safe = "".join(c if c.isprintable() else "�" for c in problem)
            self.query_one("#plugin-message", Static).update(f"Invalid: {safe}")
            return
        self.dismiss(settings)

    def action_cancel(self) -> None:
        self.dismiss(None)


class ModulesScreen(Screen[None]):
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("q", "back", "Back"),
        Binding("space", "cycle", "Change mode"),
        Binding("v", "validate", "Validate"),
        Binding("d", "diff", "Diff"),
        Binding("r", "reset", "Rollback"),
        Binding("slash", "search", "Search"),
        Binding("enter", "inspect_plugin", "Plugin details", priority=True),
    ]
    CSS = """
    #modules-content { height: 1fr; padding: 0 1; }
    #modules-help { height: auto; }
    #module-filter { height: 3; }
    #module-table { height: 1fr; min-height: 3; scrollbar-size-vertical: 1; }
    #module-table .datatable--header { text-style: bold; color: $text-accent; }
    #module-status { height: auto; }
    """

    def __init__(self, manifest: Manifest, registry: PluginRegistry | None = None) -> None:
        super().__init__()
        self.draft = ModuleDraft(manifest, registry)
        self._table_width: int | None = None
        # An aliased check is represented by its built-in row. Keep a separate row when a
        # profile explicitly names the plugin ID: that is a distinct planner entry with its
        # own mode, and must not be hidden behind the alias.
        direct_keys = {
            key
            for profile in manifest.effective_profiles().values()
            for key in profile
            if "/" in key
        }
        plugin_keys = {
            check.check_id
            for check in self.draft.registry.checks()
            if not check.check.aliases or check.check_id in direct_keys
        }
        plugin_keys.update(
            key for key in manifest.plugin_checks if self.draft.registry.check(key) is None
        )
        plugin_keys.update(direct_keys)
        self.keys = (
            [spec.key for spec in MODULES]
            + sorted(plugin_keys)
            + [f"integrations.{key}" for key in INTEGRATIONS]
        )
        self.visible_keys: list[str] = []
        self.invalid_plugins = [
            f"{plugin.plugin_id}: {plugin.reason or plugin.availability.value}"
            for plugin in self.draft.registry.plugins
            if plugin.descriptor is None
        ]

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="modules-content"):
            help_text = (
                "Session preview only — no changes saved; CI policy unaffected. "
                "Enter: plugin details/settings; no scans can be launched."
            )
            if self.invalid_plugins:
                invalid = "; ".join(self.invalid_plugins)
                safe = "".join(c if c.isprintable() else "�" for c in invalid)
                help_text += f"\nUnavailable descriptors: {safe}"
            yield Static(help_text, id="modules-help", markup=False)
            yield Input(placeholder="Filter modules (/ to focus)", id="module-filter")
            yield DataTable(id="module-table", cursor_type="row", zebra_stripes=True)
            yield Static(
                "Space: change mode | D: diff | V: validate | R: rollback | Esc: back",
                id="module-status",
                markup=False,
            )
        yield ShortcutFooter()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        self.refresh_rows()
        table.focus()

    def on_resize(self, event: Resize) -> None:
        if self._table_width is not None and event.size.width != self._table_width:
            if self.query(DataTable):
                self.refresh_rows(width=event.size.width)

    def refresh_rows(self, *, width: int | None = None) -> None:
        table = self.query_one(DataTable)
        cursor = table.cursor_row
        query = self.query_one(Input).value.casefold().strip()
        self.visible_keys = [
            key
            for key in self.keys
            if query in key.casefold()
            or (
                (registered := self.draft.registered(key)) is not None
                and query in registered.check_id.casefold()
            )
        ]
        table.clear(columns=True)
        screen_width = width if width is not None else self.size.width
        self._table_width = screen_width
        compact = screen_width < COMPACT_TABLE_WIDTH
        available = max(36, screen_width) - (8 if compact else 14)
        widths: tuple[int, ...]
        if compact:
            name_width = available * 2 // 5
            headings = table_headings("Module", "Details")
            widths = (name_width, available - name_width)
        else:
            flexible = available - 27
            name_width = flexible // 2
            headings = table_headings("Module", "Mode", "Source", "Network", "Provider / status")
            widths = (name_width, 10, 9, 8, flexible - name_width)
        for heading, column_width in zip(headings, widths, strict=True):
            table.add_column(heading, width=column_width)
        for key in self.visible_keys:
            mode, source = self.draft.mode(key)
            spec = MODULES_BY_KEY.get(key)
            registered = self.draft.registered(key)
            if "/" in key:
                network = (
                    "yes"
                    if registered and registered.check.permissions.network
                    else "no"
                    if registered
                    else "unknown"
                )
            elif spec is None:
                needs_network = INTEGRATION_NETWORK.get(key.split(".", 1)[1])
                network = "unknown" if needs_network is None else "yes" if needs_network else "no"
            else:
                _, _, _, provider = effective_module(self.draft.manifest(), spec)
                network = "yes" if spec.network_active or provider == "cloud" else "no"
            availability = (
                registered.plugin.availability.value
                if registered
                else "not registered"
                if "/" in key
                else "—"
            )
            if registered and registered.available and registered.check.entrypoint is None:
                availability = "no entrypoint"
            provider = (
                f"{registered.plugin.plugin_id} ({availability})" if registered else availability
            )
            name = Text(safe_text(key), style="bold", overflow="fold")
            if compact:
                details = Text(
                    f"Mode: {safe_text(mode)} ({safe_text(source)})\n"
                    f"Network: {safe_text(network)}\n{safe_text(provider)}",
                    overflow="fold",
                )
                table.add_row(name, details, height=None)
            else:
                cells = (
                    Text(safe_text(value), overflow="fold")
                    for value in (mode, source, network, provider)
                )
                table.add_row(name, *cells, height=None)
        if self.visible_keys:
            table.move_cursor(row=min(cursor, len(self.visible_keys) - 1))

    def on_input_changed(self, event: Input.Changed) -> None:
        self.refresh_rows()

    def action_search(self) -> None:
        self.query_one(Input).focus()

    def action_cycle(self) -> None:
        table = self.query_one(DataTable)
        if not table.has_focus or not self.visible_keys:
            return
        key = self.visible_keys[table.cursor_row]
        try:
            self.draft.cycle(key)
        except (ValidationError, ValueError) as exc:
            message = exc.errors()[0]["msg"] if isinstance(exc, ValidationError) else str(exc)
            self.query_one("#module-status", Static).update(f"Change rejected: {message}")
            return
        self.refresh_rows()
        self.query_one("#module-status", Static).update(
            f"{key}: {self.draft.mode(key)[0]} (session preview only; not saved)"
        )

    def action_validate(self) -> None:
        try:
            self.draft.validate()
        except (ValidationError, ValueError) as exc:
            message = exc.errors()[0]["msg"] if isinstance(exc, ValidationError) else str(exc)
            safe = "".join(c if c.isprintable() else "�" for c in message)
            self.query_one("#module-status", Static).update(f"Invalid: {safe}")
        else:
            self.query_one("#module-status", Static).update(
                "Draft is valid; session changes are not saved."
                if self.draft.diff()
                else "Configuration is valid. No session changes yet."
            )

    def action_inspect_plugin(self) -> None:
        table = self.query_one(DataTable)
        if not table.has_focus or not self.visible_keys:
            return
        key = self.visible_keys[table.cursor_row]
        registered = self.draft.registered(key)
        if registered is None:
            self.query_one("#module-status", Static).update(
                "No registered plugin descriptor for this check."
            )
            return
        config = self.draft.manifest().plugin_checks.get(registered.check_id)
        settings = dict(config.settings) if config else {}
        self.app.push_screen(
            PluginSettingsScreen(registered, settings),
            lambda result: self._after_plugin_settings(registered.check_id, result),
        )

    def _after_plugin_settings(self, key: str, settings: dict[str, object] | None) -> None:
        if settings is None:
            return
        current = self.draft.manifest().plugin_checks.get(key)
        if settings == (dict(current.settings) if current else {}):
            self.query_one("#module-status", Static).update(
                "Settings unchanged; no new draft changes."
            )
            return
        try:
            self.draft.set_plugin_settings(key, settings)
        except (ValueError, CheckConfigError) as exc:
            self.query_one("#module-status", Static).update(f"Settings rejected: {exc}")
            return
        self.refresh_rows()
        self.query_one("#module-status", Static).update(
            f"{key}: settings updated in session draft only."
        )

    def action_diff(self) -> None:
        self.app.push_screen(DiffScreen(self.draft.diff(), self._after_reset))

    def action_reset(self) -> None:
        if self.draft.diff():
            self.app.push_screen(DiscardScreen("Roll back session changes?"), self._after_reset)
        else:
            self.query_one("#module-status", Static).update("There are no session changes.")

    def _after_reset(self, confirm: bool | None) -> None:
        if not confirm:
            return
        self.draft.reset()
        self.refresh_rows()
        self.query_one("#module-status", Static).update(
            "Session changes rolled back. No files changed."
        )

    def action_back(self) -> None:
        if self.draft.diff():
            self.app.push_screen(DiscardScreen(), self._after_discard)
        else:
            self.app.pop_screen()

    def _after_discard(self, discard: bool | None) -> None:
        if discard:
            self.app.pop_screen()
