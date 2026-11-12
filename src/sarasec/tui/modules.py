"""Session-only module configuration preview using the shared schema."""

from __future__ import annotations

import difflib
import json
from copy import deepcopy

from pydantic import ValidationError
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import DataTable, Footer, Header, Input, Static

from sarasec.config.schema import Manifest
from sarasec.core.modules import INTEGRATION_NETWORK, INTEGRATIONS, MODULES, MODULES_BY_KEY
from sarasec.core.planner import effective_module
from sarasec.plugins.config import CheckConfigError, effective_check_config
from sarasec.plugins.registry import PluginRegistry, RegisteredCheck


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
            mode = config.mode if config else (check.check.default_mode.value if check else "off")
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
            if current not in allowed:
                raise ValueError("Current mode is not allowed by the plugin")
            config = proposed["plugin_checks"].setdefault(key, {"mode": current, "settings": {}})
            config["mode"] = allowed[(allowed.index(current) + 1) % len(allowed)]
        else:
            spec = MODULES_BY_KEY[key]
            allowed = [mode.value for mode in spec.allowed_modes]
            registered = self.registry.check(key)
            if registered is not None:
                allowed = [
                    mode for mode in allowed if mode in {m.value for m in registered.check.modes}
                ]
            if current not in allowed:
                raise ValueError("Current mode is not allowed by the plugin")
            new_mode = allowed[(allowed.index(current) + 1) % len(allowed)]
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
        config = proposed["plugin_checks"].setdefault(
            registered.check_id, {"mode": registered.check.default_mode.value, "settings": {}}
        )
        config["settings"] = settings
        self.data = Manifest.model_validate(proposed).model_dump(mode="json")

    def validate(self) -> None:
        manifest = self.manifest()
        for key, config in manifest.plugin_checks.items():
            registered = self.registry.check(key)
            if registered is None or not registered.available:
                raise ValueError(f"{key}: plugin is unavailable")
            if config.mode not in {mode.value for mode in registered.check.modes}:
                raise ValueError(f"{key}: mode {config.mode!r} is not allowed")
            try:
                effective_check_config(key, registered.check, config.settings)
            except CheckConfigError as exc:
                raise ValueError("; ".join((str(exc), *exc.problems))) from exc

    def reset(self) -> None:
        self.data = deepcopy(self.original)

    def diff(self) -> str:
        before = json.dumps(self.original, indent=2, sort_keys=True).splitlines()
        after = json.dumps(self.data, indent=2, sort_keys=True).splitlines()
        return "\n".join(
            difflib.unified_diff(before, after, "original", "session draft", lineterm="")
        )


class DiffScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape", "dismiss", "Back"), Binding("q", "dismiss", "Back")]
    CSS = """
    DiffScreen { align: center middle; }
    #diff-box { width: 95%; height: 90%; border: solid $accent; background: $surface; }
    #diff-text { height: auto; padding: 1; }
    """

    def __init__(self, diff: str) -> None:
        super().__init__()
        self.diff = diff

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="diff-box"):
            yield Static(self.diff or "No session changes.", id="diff-text", markup=False)
        yield Footer()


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
        yield Footer()

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)


class ModulesScreen(Screen[None]):
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("q", "back", "Back"),
        Binding("space", "cycle", "Change mode"),
        Binding("v", "validate", "Validate"),
        Binding("d", "diff", "Diff"),
        Binding("r", "reset", "Rollback"),
        Binding("slash", "search", "Search"),
    ]
    CSS = """
    #modules-content { height: 1fr; padding: 0 1; }
    #modules-help { height: auto; }
    #module-filter { height: 3; }
    #module-table { height: 1fr; min-height: 3; }
    #module-status { height: auto; }
    """

    def __init__(self, manifest: Manifest) -> None:
        super().__init__()
        self.draft = ModuleDraft(manifest)
        self.keys = [spec.key for spec in MODULES] + [f"integrations.{key}" for key in INTEGRATIONS]
        self.visible_keys: list[str] = []

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="modules-content"):
            yield Static(
                "Session preview only — no changes saved; CI policy unaffected. "
                "Adapters unavailable; no scans can be launched.",
                id="modules-help",
            )
            yield Input(placeholder="Filter modules (/ to focus)", id="module-filter")
            yield DataTable(id="module-table", cursor_type="row")
            yield Static(
                "Space: change mode | D: diff | V: validate | R: rollback | Esc: back",
                id="module-status",
            )
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns("Module", "Mode", "Source", "Network")
        self.refresh_rows()
        table.focus()

    def refresh_rows(self) -> None:
        table = self.query_one(DataTable)
        cursor = table.cursor_row
        query = self.query_one(Input).value.casefold().strip()
        self.visible_keys = [key for key in self.keys if query in key.casefold()]
        table.clear()
        for key in self.visible_keys:
            mode, source = self.draft.mode(key)
            spec = MODULES_BY_KEY.get(key)
            if spec is None:
                needs_network = INTEGRATION_NETWORK.get(key.split(".", 1)[1])
                network = "unknown" if needs_network is None else "yes" if needs_network else "no"
            else:
                _, _, _, provider = effective_module(self.draft.manifest(), spec)
                network = "yes" if spec.network_active or provider == "cloud" else "no"
            table.add_row(key, mode, source, network)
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
        except ValidationError as exc:
            self.query_one("#module-status", Static).update(
                f"Change rejected: {exc.errors()[0]['msg']}"
            )
            return
        self.refresh_rows()
        self.query_one("#module-status", Static).update(
            f"{key}: {self.draft.mode(key)[0]} (session preview only; not saved)"
        )

    def action_validate(self) -> None:
        try:
            self.draft.manifest()
        except ValidationError as exc:
            self.query_one("#module-status", Static).update(f"Invalid: {exc.errors()[0]['msg']}")
        else:
            self.query_one("#module-status", Static).update(
                "Draft is valid. Nothing has been saved."
            )

    def action_diff(self) -> None:
        self.app.push_screen(DiffScreen(self.draft.diff()))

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
