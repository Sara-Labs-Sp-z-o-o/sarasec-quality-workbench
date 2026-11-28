"""Clickable shortcut footers with a shared layout across screens."""

from collections.abc import Iterable
from enum import IntEnum
from itertools import groupby

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import ActiveBinding, Binding, BindingType
from textual.containers import Horizontal
from textual.events import Click, Resize
from textual.widgets import Footer, Static


class ShortcutGroup(IntEnum):
    NAVIGATION = 0
    ACTIONS = 1
    MORE = 2

    @property
    def label(self) -> str:
        return self.name.title()


_NAVIGATION_ACTIONS = {
    "back",
    "cancel",
    "dismiss",
    "finding_counts",
    "history",
    "inspect_plugin",
    "launch",
    "modules",
    "next_history",
    "next_page",
    "open_finding",
    "open_reference",
    "open_run",
    "open_selected",
    "page_details",
    "plan",
    "previous_history",
    "previous_page",
    "results",
    "run",
    "show_advisories",
    "toggle_activity",
}
_MORE_ACTIONS = {"command_palette", "help", "quit"}


def _group(binding: Binding) -> ShortcutGroup:
    action = binding.action.partition("(")[0].rsplit(".", 1)[-1]
    if action in _NAVIGATION_ACTIONS:
        return ShortcutGroup.NAVIGATION
    if action in _MORE_ACTIONS:
        return ShortcutGroup.MORE
    return ShortcutGroup.ACTIONS


def _shortcut_text(app: App[None], binding: Binding) -> Text:
    text = Text()
    text.append(app.get_key_display(binding), style="bold cyan")
    text.append(f" {binding.description}")
    return text


def _row_width(entries: Iterable[tuple[ShortcutGroup, int]]) -> int:
    width = 0
    previous = None
    for group, shortcut_width in entries:
        if group != previous:
            width += len(group.label) + 2
            previous = group
        width += shortcut_width
    return width


def _visible_bindings(bindings: Iterable[Binding], palette_key: str) -> Iterable[Binding]:
    actions: set[str] = set()
    for binding in bindings:
        if (binding.show or binding.key == palette_key) and binding.action not in actions:
            actions.add(binding.action)
            yield binding


def single_row_width(app: App[None], screens: Iterable[Iterable[BindingType]]) -> int:
    """Measure the widest footer across the application's screen bindings."""
    common = list(Binding.make_bindings(app.BINDINGS))
    if app.ENABLE_COMMAND_PALETTE:
        common.append(
            Binding(
                app.COMMAND_PALETTE_BINDING,
                "command_palette",
                "palette",
                key_display=app.COMMAND_PALETTE_DISPLAY,
            )
        )
    widest = 0
    for bindings in screens:
        by_key = {binding.key: binding for binding in common}
        by_key.update((binding.key, binding) for binding in Binding.make_bindings(bindings))
        shown = _visible_bindings(by_key.values(), app.COMMAND_PALETTE_BINDING)
        widths = sorted(
            (_group(binding), _shortcut_text(app, binding).cell_len + 2) for binding in shown
        )
        widest = max(widest, _row_width(widths))
    return widest


class ShortcutKey(Static, can_focus=False):
    def __init__(self, active: ActiveBinding, label: Text) -> None:
        super().__init__(label, id=active.binding.id, markup=False)
        self.active = active
        self.tooltip = active.tooltip or None
        self.set_class(not active.enabled, "-disabled")

    async def on_click(self, event: Click) -> None:
        event.stop()
        if self.active.enabled:
            await self.app.run_action(self.active.binding.action, self.active.node)
        else:
            self.app.bell()


class ShortcutFooter(Footer):
    """Use two rows on every screen whenever a full footer would overflow."""

    DEFAULT_CSS = """
    ShortcutFooter { layout: vertical; }
    ShortcutFooter .shortcut-row { height: 1; width: auto; }
    ShortcutKey, .shortcut-section { width: auto; height: 1; padding: 0 1; text-wrap: nowrap; }
    .shortcut-section { color: $text-accent; text-style: bold; background: $surface; }
    ShortcutKey:hover { background: $block-hover-background; }
    ShortcutKey.-disabled { text-style: dim; }
    """

    _footer_width = 0

    def __init__(self, *, id: str | None = None, include_app_navigation: bool = True) -> None:
        super().__init__(id=id, show_command_palette=include_app_navigation)
        self.include_app_navigation = include_app_navigation

    def _set_rows(self, available: int, total: int = 0) -> bool:
        widest = max(total, getattr(self.app, "footer_single_row_width", 0))
        two_rows = available < widest
        self.styles.height = 2 if two_rows else 1
        return two_rows

    def on_mount(self) -> None:
        self._set_rows(self.screen.size.width or self.app.size.width)
        self.bindings_changed(self.screen)

    def on_resize(self, event: Resize) -> None:
        if event.size.width != self._footer_width:
            self._footer_width = event.size.width
            self.call_after_refresh(self.recompose)

    def compose(self) -> ComposeResult:
        if not self._bindings_ready:
            return
        app = self.app
        screen = self.screen
        active = {
            key: item
            for key, item in screen.active_bindings.items()
            if self.include_app_navigation
            or item.node is screen
            or item.binding.action in {"help", "quit"}
        }
        palette_key = app.COMMAND_PALETTE_BINDING if self.show_command_palette else ""
        entries = [
            (_group(binding), active[binding.key], _shortcut_text(app, binding))
            for binding in _visible_bindings(
                (item.binding for item in active.values()), palette_key
            )
        ]
        entries.sort(key=lambda entry: entry[0])
        widths = [(group, label.cell_len + 2) for group, _, label in entries]
        available = self.size.width or self.screen.size.width
        two_rows = self._set_rows(available, _row_width(widths))
        split = len(entries)
        if two_rows and len(entries) > 1:

            def split_score(index: int) -> tuple[int, bool, int]:
                upper = _row_width(widths[:index])
                lower = _row_width(widths[index:])
                inside_group = widths[index - 1][0] == widths[index][0]
                return max(0, max(upper, lower) - available), inside_group, abs(upper - lower)

            split = min(range(1, len(entries)), key=split_score)

        rows = (entries[:split], entries[split:]) if two_rows else (entries,)
        for row in rows:
            with Horizontal(classes="shortcut-row"):
                for group, shortcuts in groupby(row, key=lambda entry: entry[0]):
                    yield Static(group.label, classes="shortcut-section", markup=False)
                    for _, shortcut, label in shortcuts:
                        yield ShortcutKey(shortcut, label)
