"""Edit a plugin's declared settings through descriptor-backed controls."""

from __future__ import annotations

import json

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Footer, Input, Label, Select, Static

from sarasec.core.text import safe_text
from sarasec.plugins.config import CheckConfigError, effective_check_config
from sarasec.plugins.descriptor import (
    BooleanOption,
    ConfigOption,
    EnumOption,
    IntegerOption,
    StringListOption,
    has_control_chars,
)
from sarasec.plugins.registry import RegisteredCheck
from sarasec.tui.export import ExportFormScroll

_CONTROL_FREE = r"[^\x00-\x1f\x7f-\x9f]*"


def _field(
    option: ConfigOption, value: object, *, disabled: bool, field_id: str
) -> Input | Select[bool] | Select[str]:
    if isinstance(option, BooleanOption):
        return Select(
            [("Yes", True), ("No", False)],
            value=value if isinstance(value, bool) else Select.BLANK,
            disabled=disabled,
            id=field_id,
        )
    if isinstance(option, EnumOption):
        return Select(
            [(Text(safe_text(choice)), choice) for choice in option.choices],
            value=value if isinstance(value, str) and value in option.choices else Select.BLANK,
            disabled=disabled,
            id=field_id,
        )
    text = "" if value is None else str(value)
    if has_control_chars(text):
        text = safe_text(text)
    if isinstance(option, IntegerOption):
        return Input(
            value=text,
            type="integer",
            placeholder=f"{option.minimum} to {option.maximum}",
            disabled=disabled,
            id=field_id,
        )
    if isinstance(option, StringListOption):
        return Input(
            value=json.dumps(value, ensure_ascii=True) if value is not None else "",
            placeholder='["first", "second"]',
            restrict=_CONTROL_FREE,
            disabled=disabled,
            id=field_id,
        )
    return Input(
        value=text,
        max_length=option.max_length,
        restrict=_CONTROL_FREE,
        disabled=disabled,
        id=field_id,
    )


class PluginFieldsScreen(ModalScreen[dict[str, object] | None]):
    BINDINGS = [
        Binding("escape", "dismiss", "Back"),
        Binding("down", "next_field", show=False, priority=True),
        Binding("up", "previous_field", show=False, priority=True),
    ]
    CSS = """
    PluginFieldsScreen { align: center middle; }
    #plugin-fields { width: 95%; height: 90%; padding: 1 2;
                     border: solid $accent; background: $surface; }
    #plugin-fields Label, #plugin-fields Static { height: auto; }
    #plugin-fields .setting-title { margin-top: 1; text-style: bold; }
    """

    def __init__(self, registered: RegisteredCheck, settings: dict[str, object]) -> None:
        super().__init__()
        self.registered = registered
        self.settings = settings

    def compose(self) -> ComposeResult:
        check = self.registered.check
        with ExportFormScroll(id="plugin-fields"):
            yield Static(
                f"{safe_text(check.title)} · settings schema {check.config.version}", markup=False
            )
            for name, option in check.config.options.items():
                required = option.default is None
                override = required or name in self.settings
                label = safe_text(name.replace("_", " ")) + (" · required" if required else "")
                yield Label(Text(label), classes="setting-title")
                if option.description:
                    yield Static(safe_text(option.description), markup=False)
                if not required:
                    yield Checkbox("Override default", value=override, id=f"override-{name}")
                    inherited = Static(
                        f"Default · {json.dumps(option.default, ensure_ascii=True)}",
                        id=f"default-{name}",
                        markup=False,
                    )
                    inherited.display = not override
                    yield inherited
                field = _field(
                    option,
                    self.settings.get(name, option.default),
                    disabled=not override,
                    field_id=f"setting-{name}",
                )
                field.display = override
                yield field
            yield Button("Apply to draft", id="apply-fields")
            yield Static(id="plugin-field-status", markup=False)
        yield Footer()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        return not any(select.expanded for select in self.query(Select))

    def action_next_field(self) -> None:
        self.focus_next()

    def action_previous_field(self) -> None:
        self.focus_previous()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self.focus_next()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        name = (event.checkbox.id or "").removeprefix("override-")
        field = self.query_one(f"#setting-{name}")
        field.disabled = not event.value
        field.display = event.value
        self.query_one(f"#default-{name}").display = not event.value

    def _draft(self) -> dict[str, object]:
        draft = dict(self.settings)
        for name, option in self.registered.check.config.options.items():
            field = self.query_one(f"#setting-{name}")
            assert isinstance(field, (Input, Select))
            if field.disabled:
                draft.pop(name, None)
            elif isinstance(field, Select):
                if field.is_blank():
                    raise ValueError(f"{name} requires a selection")
                draft[name] = field.value
            elif isinstance(option, IntegerOption):
                if not field.value:
                    raise ValueError(f"{name} requires an integer")
                draft[name] = int(field.value)
            elif isinstance(option, StringListOption):
                if not field.value:
                    raise ValueError(f"{name} requires a list such as []")
                draft[name] = json.loads(field.value)
            else:
                original = self.settings.get(name)
                # Existing control-bearing strings must still fail shared validation if left
                # untouched. The terminal renders the escaped value so it cannot run controls.
                if (
                    isinstance(original, str)
                    and has_control_chars(original)
                    and field.value == safe_text(original)
                ):
                    continue
                draft[name] = field.value
        return draft

    def on_button_pressed(self, event: Button.Pressed) -> None:
        try:
            draft = self._draft()
            effective_check_config(self.registered.check_id, self.registered.check, draft)
        except (CheckConfigError, ValueError) as exc:
            problems = exc.problems if isinstance(exc, CheckConfigError) else ()
            status = self.query_one("#plugin-field-status", Static)
            status.update(safe_text(" | ".join((str(exc), *problems))))
            status.scroll_visible(animate=False)
            return
        self.dismiss(draft)
