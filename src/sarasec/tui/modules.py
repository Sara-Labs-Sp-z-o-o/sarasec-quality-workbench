"""Target-local module settings editor using the shared schema."""

from __future__ import annotations

import asyncio
import difflib
import json
import sqlite3
from collections.abc import Callable
from copy import deepcopy

from pydantic import ValidationError
from rich.highlighter import JSONHighlighter
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.events import Resize
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, DataTable, Header, Input, Label, Select, SelectionList, Static

from sarasec.advisory.ollama import OWNER as ADVICE_CHECK_ID
from sarasec.config.loader import ConfigError, LoadedManifest
from sarasec.config.schema import Manifest
from sarasec.core.module_config import (
    GateChange,
    ModuleConfiguration,
    ModuleConfigurationState,
    validate_module_configuration,
)
from sarasec.core.modules import INTEGRATION_NETWORK, INTEGRATIONS, MODULES, MODULES_BY_KEY
from sarasec.core.planner import effective_module
from sarasec.core.store import ModuleRevision, Store, StoreError
from sarasec.core.text import safe_text
from sarasec.findings.models import RunRecord
from sarasec.plugins.config import CheckConfigError, effective_check_config
from sarasec.plugins.registry import PluginRegistry, RegisteredCheck
from sarasec.tui.advice import AdvicePreviewScreen
from sarasec.tui.export import ExportFormScroll
from sarasec.tui.findings import clean, status_style
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.inputs import PrintableInput
from sarasec.tui.overview import read_latest_attempt
from sarasec.tui.plugin_fields import PluginFieldsScreen
from sarasec.tui.posthog import POSTHOG_CHECK_ID, PostHogPreviewScreen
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

    def set_profile_members(self, profile: str, selected: tuple[str, ...]) -> None:
        previous = self.manifest().effective_profiles()[profile]
        if set(selected) == set(previous):
            return
        original = Manifest.model_validate(self.original).effective_profiles().get(profile)
        proposed = deepcopy(self.data)
        if original is not None and set(selected) == set(original):
            if profile in self.original["profiles"]:
                proposed["profiles"][profile] = list(original)
            else:
                proposed["profiles"].pop(profile, None)
        else:
            ordered = [key for key in previous if key in selected]
            ordered.extend(key for key in selected if key not in previous)
            proposed["profiles"][profile] = ordered
        Manifest.model_validate(proposed)
        self.data = proposed

    def set_profile_definition(self, name: str, default: str) -> None:
        if name and name in self.manifest().effective_profiles():
            raise ValueError(f"Profile {name!r} already exists.")
        proposed = deepcopy(self.data)
        if name:
            proposed["profiles"][name] = []
        proposed["execution"]["default_profile"] = default
        Manifest.model_validate(proposed)
        self.data = proposed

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
        try:
            validate_module_configuration(self.manifest(), self.registry)
        except ConfigError as exc:
            raise ValueError(" | ".join((str(exc), *exc.problems))) from exc

    def reset(self) -> None:
        self.data = deepcopy(self.original)

    def diff(self) -> str:
        return configuration_diff(self.original, self.data, "session draft")


def configuration_diff(before: object, after: object, label: str) -> str:
    lines_before = json.dumps(before, indent=2, sort_keys=True).splitlines()
    lines_after = json.dumps(after, indent=2, sort_keys=True).splitlines()
    return "\n".join(difflib.unified_diff(lines_before, lines_after, "current", label, lineterm=""))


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


class RevisionScreen(ModalScreen[int | None]):
    BINDINGS = [Binding("escape", "dismiss", "Back")]
    CSS = """
    RevisionScreen { align: center middle; }
    #revision-picker { width: 95%; height: 90%; padding: 1;
                       border: solid $accent; background: $surface; }
    #revision-diff { height: 1fr; background: #1e1e1e; }
    """

    def __init__(
        self, config: ModuleConfiguration, state: ModuleConfigurationState, draft: ModuleDraft
    ) -> None:
        super().__init__()
        self.config = config
        self.state = state
        self.draft = draft
        self.choices = {revision.id: revision for revision in state.revisions[1:]}

    def compose(self) -> ComposeResult:
        options = [
            (
                Text(
                    f"Revision {revision.id} · {safe_text(revision.created_at)}"
                    + (f" · {safe_text(revision.policy_owner)}" if revision.policy_owner else "")
                ),
                revision.id,
            )
            for revision in self.choices.values()
        ]
        options.append((Text("Repository manifest"), 0))
        with Vertical(id="revision-picker"):
            yield Static("Restore a previous configuration as a new revision")
            yield Select(options, value=options[0][1], allow_blank=False, id="revision-choice")
            with VerticalScroll(id="revision-diff"):
                yield Static(id="revision-preview", markup=False)
            yield Button("Restore", id="restore-revision", disabled=True)
        yield ShortcutFooter()

    def on_select_changed(self, event: Select.Changed) -> None:
        if not isinstance(event.value, int):
            return
        preview = self.query_one("#revision-preview", Static)
        restore = self.query_one("#restore-revision", Button)
        revision = self.choices.get(event.value)
        try:
            candidate = self.config.effective(self.state.base, revision)
        except ConfigError as exc:
            preview.update(safe_text(str(exc)))
            restore.disabled = True
            return
        label = f"revision {revision.id}" if revision else "repository manifest"
        diff = configuration_diff(
            self.draft.original, candidate.manifest.model_dump(mode="json"), label
        )
        preview.update(format_diff(diff) if diff else "The configuration matches this revision.")
        restore.disabled = False

    def on_button_pressed(self, event: Button.Pressed) -> None:
        value = self.query_one("#revision-choice", Select).value
        if event.button.id == "restore-revision" and isinstance(value, int):
            self.dismiss(value)


class GateConfirmationScreen(ModalScreen[str | None]):
    AUTO_FOCUS = "#gate-policy-owner"
    BINDINGS = [
        Binding("escape", "dismiss", "Cancel"),
        Binding("up", "move_focus", show=False, priority=True),
        Binding("down", "move_focus", show=False, priority=True),
        Binding("pageup", "page_details(-1)", show=False, priority=True),
        Binding("pagedown", "page_details(1)", "Scroll details", priority=True),
    ]
    CSS = """
    GateConfirmationScreen { align: center middle; }
    #gate-confirmation { width: 90%; height: 90%; max-height: 18;
                         padding: 0 1; border: solid $accent; background: $surface; }
    #gate-details { height: 1fr; min-height: 1; }
    #gate-details Static { height: auto; }
    """

    def __init__(self, changes: tuple[GateChange, ...], baseline_ref: str) -> None:
        super().__init__()
        self.changes = changes
        self.baseline_ref = baseline_ref

    def compose(self) -> ComposeResult:
        lines = [
            "Confirm new local gates",
            f"Configured baseline ref: {safe_text(self.baseline_ref)}",
            "Choose a stored baseline at run setup. The default is no baseline.",
        ]
        for change in self.changes:
            profiles = ", ".join(change.profiles) or "outside the configured profiles"
            lines.append(
                f"{change.key} · {profiles} · severity ≥ {change.threshold.min_severity.value}"
                f" · confidence ≥ {change.threshold.min_confidence.value}"
            )
        lines.extend(
            (
                "",
                "Eligible findings can block local runs. "
                "Missing baseline or coverage can make a run incomplete.",
                "CI uses the repository manifest. Record the policy owner before saving.",
            )
        )
        with Vertical(id="gate-confirmation"):
            with VerticalScroll(id="gate-details"):
                yield Static("\n".join(lines), markup=False)
            yield Input(
                placeholder="Policy owner",
                max_length=100,
                restrict=r"[^\x00-\x1f\x7f-\x9f]*",
                id="gate-policy-owner",
                compact=True,
            )
            yield Button("Confirm gates", id="confirm-gates", disabled=True)
        yield ShortcutFooter()

    def on_input_changed(self, event: Input.Changed) -> None:
        owner = event.value.strip()
        self.query_one("#confirm-gates", Button).disabled = not (owner and owner.isprintable())

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if not (button := self.query_one("#confirm-gates", Button)).disabled:
            button.focus()

    def action_move_focus(self) -> None:
        self.focus_next()

    def action_page_details(self, direction: int) -> None:
        details = self.query_one("#gate-details", VerticalScroll)
        details.scroll_relative(y=direction * details.scrollable_content_region.height)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "confirm-gates":
            self.dismiss(self.query_one("#gate-policy-owner", Input).value.strip())


class PluginSettingsScreen(ModalScreen[dict[str, object] | None]):
    """Inspect a plugin check and edit its session settings as JSON."""

    BINDINGS = [
        Binding("escape", "cancel", "Back"),
        Binding("ctrl+f", "fields", "Edit fields", priority=True),
        Binding("ctrl+r", "preview_request", "Request preview", priority=True),
    ]
    CSS = """
    PluginSettingsScreen { align: center middle; }
    #plugin-box { width: 95%; height: 90%; border: solid $accent; background: $surface; }
    #plugin-heading { height: 1; padding: 0 1; text-style: bold; color: $accent; }
    #plugin-scroll { height: 1fr; min-height: 1; }
    #plugin-details { height: auto; padding: 0 1; }
    #plugin-settings { height: 3; }
    #plugin-message { height: auto; max-height: 2; padding: 0 1; }
    """

    def __init__(
        self,
        registered: RegisteredCheck,
        settings: dict[str, object],
        advice_manifest: LoadedManifest | None = None,
    ) -> None:
        super().__init__()
        self.registered = registered
        self.settings = settings
        self.advice_manifest = advice_manifest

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

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "fields":
            return self.registered.available and bool(self.registered.check.config.options)
        if action == "preview_request":
            return self.advice_manifest is not None or (
                self.registered.available and self.registered.check_id == POSTHOG_CHECK_ID
            )
        return True

    def action_preview_request(self) -> None:
        if self.advice_manifest is not None:
            self.app.push_screen(AdvicePreviewScreen(self.advice_manifest))
        elif self.registered.available and self.registered.check_id == POSTHOG_CHECK_ID:
            try:
                settings = self._read_settings(self.query_one(Input).value)
                values = effective_check_config(
                    self.registered.check_id, self.registered.check, settings
                ).values
            except (ValueError, CheckConfigError):
                self.query_one("#plugin-message", Static).update(
                    "Review the PostHog plugin settings before previewing."
                )
                return
            self.app.push_screen(
                PostHogPreviewScreen(
                    values["project_id"], values["region"], values.get("origin", "")
                )
            )

    def action_fields(self) -> None:
        try:
            settings = self._read_settings(self.query_one(Input).value)
        except ValueError as exc:
            self.query_one("#plugin-message", Static).update(safe_text(str(exc)))
            return
        self.app.push_screen(PluginFieldsScreen(self.registered, settings), self._after_fields)

    def _after_fields(self, settings: dict[str, object] | None) -> None:
        if settings is not None:
            self.dismiss(settings)

    @staticmethod
    def _read_settings(value: str) -> dict[str, object]:
        settings = json.loads(value)
        if not isinstance(settings, dict) or not all(isinstance(k, str) for k in settings):
            raise ValueError("Settings must be a JSON object with string keys")
        return settings

    def on_input_submitted(self, event: Input.Submitted) -> None:
        try:
            settings = self._read_settings(event.value)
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


class ProfileChecksScreen(Screen[tuple[str, ...] | None]):
    AUTO_FOCUS = "#profile-check-list"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("ctrl+enter", "apply_profile", "Apply to draft"),
    ]
    CSS = """
    #profile-editor { height: 1fr; padding: 0 1; }
    #profile-editor-title, #profile-editor-note { height: auto; }
    #profile-check-list { height: 1fr; min-height: 2; }
    #profile-editor-apply { height: 3; }
    """

    def __init__(self, profile: str, keys: tuple[str, ...], members: tuple[str, ...]) -> None:
        super().__init__()
        self.profile = profile
        self.keys = keys
        self.members = frozenset(members)

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical(id="profile-editor"):
            title = Text(overflow="fold")
            title.append("PROFILE CHECKS  ", style="bold cyan")
            title.append(safe_text(self.profile), style="bold")
            yield Static(title, id="profile-editor-title", markup=False)
            yield Static(
                "Space toggles · Ctrl+Enter applies to draft.",
                id="profile-editor-note",
                markup=False,
            )
            yield SelectionList[str](
                *((Text(safe_text(key)), key, key in self.members) for key in self.keys),
                id="profile-check-list",
            )
            yield Button("Apply to draft", id="profile-editor-apply")
        yield ShortcutFooter(include_app_navigation=False, include_palette=True)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "profile-editor-apply":
            self.action_apply_profile()

    def action_apply_profile(self) -> None:
        self.dismiss(tuple(self.query_one("#profile-check-list", SelectionList).selected))

    def action_back(self) -> None:
        self.dismiss(None)


class ProfileDefinitionScreen(Screen[tuple[str, str] | None]):
    AUTO_FOCUS = "#default-profile"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("up", "previous_field", show=False, priority=True),
        Binding("down", "next_field", show=False, priority=True),
    ]
    CSS = """
    #profile-form { height: 1fr; padding: 0 1; }
    #profile-form Static, #profile-form Label { height: auto; }
    #default-profile, #new-profile { width: 100%; max-width: 46; }
    #apply-profile-definition { margin-top: 1; }
    """

    def __init__(self, names: tuple[str, ...], default: str) -> None:
        super().__init__()
        self.names = names
        self.default = default

    def compose(self) -> ComposeResult:
        yield Header()
        with ExportFormScroll(id="profile-form"):
            yield Static(Text("PROFILE SETTINGS", style="bold cyan"), markup=False)
            yield Label("Default local profile")
            yield Select(
                [(Text(safe_text(name)), name) for name in self.names],
                value=self.default,
                allow_blank=False,
                type_to_search=False,
                id="default-profile",
            )
            yield Label("New empty profile (optional)")
            yield PrintableInput(placeholder="e.g. review-fast", max_length=64, id="new-profile")
            yield Button("Apply to draft", id="apply-profile-definition")
        yield ShortcutFooter(include_app_navigation=False, include_palette=True)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in {"back", "previous_field", "next_field"}:
            return not self.query_one(Select).expanded
        return True

    def action_next_field(self) -> None:
        self.focus_next()

    def action_previous_field(self) -> None:
        self.focus_previous()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self.focus_next()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "apply-profile-definition":
            return
        default = self.query_one(Select).value
        if isinstance(default, str):
            name = self.query_one("#new-profile", Input).value.strip()
            self.dismiss((name, default))

    def action_back(self) -> None:
        self.dismiss(None)


class ModulesScreen(Screen[None]):
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("q", "back", "Back"),
        Binding("space", "cycle", "Change mode"),
        Binding("v", "validate", "Validate"),
        Binding("d", "diff", "Diff"),
        Binding("r", "reset", "Rollback"),
        Binding("ctrl+s", "save", "Save"),
        Binding("slash", "search", "Search"),
        Binding("f5", "reload_results", "Refresh"),
        Binding("b", "edit_profile", "Profile checks"),
        Binding("u", "profile_settings", "Profiles"),
        Binding("enter", "inspect_plugin", "Plugin details", priority=True),
    ]
    CSS = """
    #modules-content { height: 1fr; padding: 0 1; }
    #modules-help, #modules-recorded-run { height: auto; }
    #module-table { height: 1fr; min-height: 3; scrollbar-size-vertical: 1; }
    #module-table .datatable--header { text-style: bold; color: $text-accent; }
    #module-status { height: auto; }
    """

    def __init__(
        self,
        manifest: Manifest,
        registry: PluginRegistry | None = None,
        *,
        local: tuple[ModuleConfiguration, ModuleConfigurationState] | None = None,
        repository_manifest: LoadedManifest | None = None,
        store: Store | None = None,
        profile: str | None = None,
        on_saved: Callable[[Manifest], None] | None = None,
    ) -> None:
        super().__init__()
        self.on_saved = on_saved
        self.draft = ModuleDraft(manifest, registry)
        self._table_width: int | None = None
        self.local = local
        self.repository_manifest = repository_manifest
        self.store = store
        self.profile = (
            profile
            if profile is not None and profile in manifest.effective_profiles()
            else manifest.execution.default_profile
        )
        self.saved_profile = self.profile
        self.record: RunRecord | None = None
        self.visible_keys: list[str] = []
        self.invalid_plugins = [
            f"{plugin.plugin_id}: {plugin.reason or plugin.availability.value}"
            for plugin in self.draft.registry.plugins
            if plugin.descriptor is None
        ]
        self._set_keys(manifest)

    def _set_keys(self, manifest: Manifest) -> None:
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

    def _help(self) -> str:
        if self.local is None:
            text = "Session preview. Enter opens plugin settings."
        else:
            _, state = self.local
            revision = (
                f"revision {state.revisions[0].id}" if state.revisions else "repository manifest"
            )
            text = (
                f"Schema {state.base.manifest.schema_version} · {revision}"
                f" · Profile: {safe_text(self.profile)} · CI: repo"
            )
            if state.recovery_reason:
                text += "\n" + safe_text(state.recovery_reason)
        if self.invalid_plugins:
            text += "\nUnavailable descriptors: " + safe_text(" | ".join(self.invalid_plugins))
        return text

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="modules-content"):
            yield Static(self._help(), id="modules-help", markup=False)
            if self.store is not None:
                yield Static("Loading latest attempt…", id="modules-recorded-run", markup=False)
            yield Input(placeholder="Filter modules (/ to focus)", id="module-filter", compact=True)
            yield DataTable(id="module-table", cursor_type="row", zebra_stripes=True)
            yield Static(
                "Space: change mode | D: diff | V: validate | R: rollback | Esc: back",
                id="module-status",
                markup=False,
            )
        yield ShortcutFooter()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in {"edit_profile", "profile_settings"}:
            return self.local is not None
        if action == "reload_results":
            return self.store is not None
        if action == "save" and self.local is None:
            return False
        return True

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        self.refresh_rows()
        table.focus()
        if self.store is not None:
            self.action_reload_results()

    def _record_label(self) -> Static | None:
        if (
            not self.is_attached
            or not self.query("#module-table")
            or not self.query("#module-filter")
        ):
            return None
        return next(iter(self.query("#modules-recorded-run").results(Static)), None)

    @work(exclusive=True)
    async def action_reload_results(self) -> None:
        if self.store is None or (current := self._record_label()) is None:
            return
        self.record = None
        current.update("Loading latest attempt…")
        self.refresh_rows()
        target = self.draft.manifest().target
        record = None
        try:
            record, note = await asyncio.to_thread(
                read_latest_attempt, self.store, target.id, target.repository
            )
        except (StoreError, OSError, sqlite3.Error, ValueError) as exc:
            note = Text(f"Cannot load latest attempt: {clean(exc)}", style="red", overflow="fold")
        # Children can detach before the screen itself finishes closing.
        current = self._record_label()
        if current is None:
            return
        self.record = record
        if self.record is not None:
            note = Text(overflow="fold")
            note.append("LATEST ATTEMPT  ", style="bold cyan")
            note.append(clean(self.record.run_id), style="bold")
            note.append(f"  ·  {clean(self.record.profile)}  ·  {clean(self.record.finished_at)}")
            revision = clean(self.record.head_sha or "not recorded")
            note.append(f"  ·  Declared HEAD {revision}", style="dim")
        current.update(note)
        self.refresh_rows()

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
                and (
                    query in registered.check_id.casefold()
                    or query in registered.check.title.casefold()
                )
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
            last_column = "Provider / result" if self.store else "Provider / status"
            headings = table_headings("Module", "Mode", "Source", "Network", last_column)
            widths = (name_width, 10, 9, 8, flexible - name_width)
        for heading, column_width in zip(headings, widths, strict=True):
            table.add_column(heading, width=column_width)
        base = self.local[1].base.manifest if self.local is not None else None
        current = self.local[1].effective.manifest if self.local is not None else None
        recorded = (
            {module.key: module.status for module in self.record.modules} if self.record else {}
        )
        for key in self.visible_keys:
            mode, source = self.draft.mode(key)
            spec = MODULES_BY_KEY.get(key)
            registered = self.draft.registered(key)
            if source != "draft" and base is not None and current is not None:
                check_id = registered.check_id if registered else key
                overridden = base.plugin_checks.get(check_id) != current.plugin_checks.get(check_id)
                if spec is not None:
                    overridden |= base.checks.get(spec.group, {}).get(
                        spec.name
                    ) != current.checks.get(spec.group, {}).get(spec.name)
                elif key.startswith("integrations."):
                    name = key.split(".", 1)[1]
                    overridden = getattr(base.integrations, name) != getattr(
                        current.integrations, name
                    )
                if overridden:
                    source = "local"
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
            label = Text(safe_text(key), style="bold", overflow="fold")
            result = Text(overflow="fold")
            if self.record is not None and not key.startswith("integrations."):
                outcome = recorded.get(key)
                result.append("Last: ", style="dim")
                result.append(
                    outcome.value if outcome is not None else "not in report",
                    style=status_style(outcome.value) if outcome is not None else "dim",
                )
                result.append("\n")
            if compact:
                result.append(f"Mode: {safe_text(mode)} ({safe_text(source)})\n")
                result.append(f"Network: {safe_text(network)}\n{safe_text(provider)}")
                table.add_row(label, result, height=None)
            else:
                result.append(safe_text(provider))
                cells = (
                    Text(safe_text(value), overflow="fold") for value in (mode, source, network)
                )
                table.add_row(label, *cells, result, height=None)
        if self.visible_keys:
            table.move_cursor(row=min(cursor, len(self.visible_keys) - 1))

    def on_input_changed(self, event: Input.Changed) -> None:
        self.refresh_rows()

    def action_profile_settings(self) -> None:
        if self.local is None:
            return
        manifest = self.draft.manifest()
        self.app.push_screen(
            ProfileDefinitionScreen(
                tuple(sorted(manifest.effective_profiles())), manifest.execution.default_profile
            ),
            self._after_profile_definition,
        )

    def _after_profile_definition(self, change: tuple[str, str] | None) -> None:
        if change is None:
            return
        name, default = change
        try:
            self.draft.set_profile_definition(name, default)
        except (ValidationError, ValueError) as exc:
            self._show_error("Profile rejected", exc)
        else:
            if name:
                self.profile = name
                message = f"Profile {name} added to draft. Press B to choose its checks."
            else:
                message = "Press D to review the profile draft or Ctrl+S to save."
            self.query_one("#modules-help", Static).update(self._help())
            self.query_one("#module-status", Static).update(message)

    def action_edit_profile(self) -> None:
        if self.local is None:
            return
        manifest = self.draft.manifest()
        profiles = manifest.effective_profiles()
        profile = self.profile if self.profile in profiles else manifest.execution.default_profile
        members = profiles[profile]
        _, state = self.local
        keys = [spec.key for spec in MODULES]
        plugin_keys = {check.check_id for check in self.draft.registry.checks()}
        for definition in (state.base.manifest, state.effective.manifest, manifest):
            defined_members = definition.effective_profiles().get(profile, ())
            plugin_keys.update(key for key in defined_members if "/" in key)
        keys.extend(sorted(plugin_keys))
        self.app.push_screen(
            ProfileChecksScreen(profile, tuple(keys), members),
            lambda members: self._after_profile_checks(profile, members),
        )

    def _after_profile_checks(self, profile: str, members: tuple[str, ...] | None) -> None:
        if members is None:
            return
        try:
            self.draft.set_profile_members(profile, members)
        except ValidationError as exc:
            self._show_error("Profile rejected", exc)
        else:
            self.query_one("#module-status", Static).update(
                "Press D to review the profile draft or Ctrl+S to save."
            )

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
            f"{key}: {self.draft.mode(key)[0]} in draft"
        )

    def action_validate(self) -> None:
        try:
            if self.local is None:
                self.draft.validate()
            else:
                config, state = self.local
                config.prepare(state, self.draft.manifest())
        except (ConfigError, ValidationError, ValueError) as exc:
            self._show_error("Invalid", exc)
        else:
            self.query_one("#module-status", Static).update(
                "Draft is valid."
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
        advice_manifest = (
            self.repository_manifest if registered.check_id == ADVICE_CHECK_ID else None
        )
        self.app.push_screen(
            PluginSettingsScreen(registered, settings, advice_manifest),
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
        self.query_one("#module-status", Static).update(f"{key}: settings updated in draft.")

    def action_diff(self) -> None:
        self.app.push_screen(DiffScreen(self.draft.diff(), self._after_reset))

    def action_reset(self) -> None:
        if self.draft.diff():
            self.app.push_screen(DiscardScreen("Roll back session changes?"), self._after_reset)
        elif self.local is not None and self.local[1].revisions:
            self.app.push_screen(RevisionScreen(*self.local, self.draft), self._after_restore)
        else:
            self.query_one("#module-status", Static).update("There are no session changes.")

    def action_save(self) -> None:
        if self.local is None:
            return
        if not self.draft.diff():
            self.query_one("#module-status", Static).update("There are no draft changes.")
            return
        config, state = self.local
        draft = self.draft.manifest()
        self._confirm_gates(
            draft, lambda owner: config.save(state, draft, policy_owner=owner), "Save failed"
        )

    def _after_restore(self, revision_id: int | None) -> None:
        if self.local is None or revision_id is None:
            return
        config, state = self.local
        revision = next((r for r in state.revisions[1:] if r.id == revision_id), None)
        if revision_id != 0 and revision is None:
            return
        try:
            draft = config.effective(state.base, revision).manifest
        except ConfigError as exc:
            self._show_error("Restore failed", exc)
            return
        self._confirm_gates(
            draft,
            lambda owner: config.restore(
                state, revision.id if revision else None, policy_owner=owner
            ),
            "Restore failed",
        )

    def _confirm_gates(
        self,
        draft: Manifest,
        write: Callable[[str | None], tuple[LoadedManifest, ModuleRevision]],
        error: str,
    ) -> None:
        assert self.local is not None
        config, state = self.local
        try:
            changes = config.gate_changes(state, draft)
        except ConfigError as exc:
            self._show_error(error, exc)
            return

        def commit(owner: str | None) -> None:
            try:
                effective, revision = write(owner)
            except (ConfigError, StoreError, OSError, sqlite3.Error) as exc:
                self._show_error(error, exc)
            else:
                self._use_revision(effective, revision)

        if changes:
            self.app.push_screen(
                GateConfirmationScreen(changes, draft.target.baseline_ref),
                lambda owner: commit(owner) if owner is not None else None,
            )
        else:
            commit(None)

    def _show_error(self, label: str, exc: Exception) -> None:
        problems = exc.problems if isinstance(exc, ConfigError) else ()
        message = safe_text(" | ".join((str(exc), *problems)))
        self.query_one("#module-status", Static).update(f"{label}: {message}")

    def _use_revision(self, effective: LoadedManifest, revision: ModuleRevision) -> None:
        assert self.local is not None
        config, state = self.local
        self.local = (
            config,
            ModuleConfigurationState(state.base, effective, [revision, *state.revisions]),
        )
        self.draft = ModuleDraft(effective.manifest, self.draft.registry)
        if (
            self.profile == state.effective.manifest.execution.default_profile
            or self.profile not in effective.manifest.effective_profiles()
        ):
            self.profile = effective.manifest.execution.default_profile
        self.saved_profile = self.profile
        self._set_keys(effective.manifest)
        self.refresh_rows()
        self.query_one("#modules-help", Static).update(self._help())
        self.query_one("#module-status", Static).update(f"Saved local revision {revision.id}.")
        if self.on_saved is not None:
            self.on_saved(effective.manifest)

    def _after_reset(self, confirm: bool | None) -> None:
        if not confirm:
            return
        self.draft.reset()
        self.profile = self.saved_profile
        self.query_one("#modules-help", Static).update(self._help())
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
