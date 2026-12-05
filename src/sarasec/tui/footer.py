"""Clickable shortcut footers with a shared layout across screens."""

from collections.abc import Collection, Iterable
from enum import IntEnum
from itertools import combinations, groupby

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
    "edit_modules",
    "edit_profile",
    "finding_counts",
    "finding_location",
    "history",
    "inspect_plugin",
    "launch",
    "modules",
    "next_history",
    "next_page",
    "open_finding",
    "open_reference",
    "open_results",
    "open_run",
    "open_selected",
    "overview",
    "page_details",
    "plan",
    "preview_plan",
    "profile_settings",
    "previous_history",
    "previous_page",
    "preview_source",
    "results",
    "retry_check",
    "run",
    "settings",
    "show_advisories",
    "toggle_activity",
}
_MORE_ACTIONS = {"command_palette", "diagnostics", "help", "quit"}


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


def _row_breaks(
    widths: list[tuple[ShortcutGroup, int]], rows: int, available: int
) -> tuple[int, ...]:
    if not widths:
        return ()

    def score(cuts: tuple[int, ...]) -> tuple[int, int, int]:
        starts, ends = (0, *cuts), (*cuts, len(widths))
        sizes = [_row_width(widths[start:end]) for start, end in zip(starts, ends, strict=True)]
        split_groups = sum(widths[index - 1][0] == widths[index][0] for index in cuts)
        return max(0, max(sizes) - available), split_groups, max(sizes) - min(sizes)

    cuts = min(combinations(range(1, len(widths)), min(rows, len(widths)) - 1), key=score)
    return (*cuts, len(widths))


def _fit_widths(widths: list[tuple[ShortcutGroup, int]]) -> tuple[int, int]:
    ends = _row_breaks(widths, 2, 0)
    starts = (0, *ends)[:-1]
    two_rows = max(
        (_row_width(widths[start:end]) for start, end in zip(starts, ends, strict=True)),
        default=0,
    )
    return _row_width(widths), two_rows


def footer_fit_widths(app: App[None], screens: Iterable[Iterable[BindingType]]) -> tuple[int, int]:
    """Measure the widths needed for one and two rows across all screens."""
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
    one_row = two_rows = 0
    for bindings in screens:
        by_key = {binding.key: binding for binding in common}
        by_key.update((binding.key, binding) for binding in Binding.make_bindings(bindings))
        shown = _visible_bindings(by_key.values(), app.COMMAND_PALETTE_BINDING)
        widths = sorted(
            (_group(binding), _shortcut_text(app, binding).cell_len + 2) for binding in shown
        )
        single, double = _fit_widths(widths)
        one_row, two_rows = max(one_row, single), max(two_rows, double)
    return one_row, two_rows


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
    """Allow up to three rows at the same breakpoints across screens.

    Screens with a compact shortcut list retain their full keyboard bindings.
    """

    DEFAULT_CSS = """
    ShortcutFooter { layout: vertical; }
    ShortcutFooter .shortcut-row { height: 1; width: auto; }
    ShortcutKey, .shortcut-section { width: auto; height: 1; padding: 0 1; text-wrap: nowrap; }
    .shortcut-section { color: $text-accent; text-style: bold; background: $surface; }
    ShortcutKey:hover { background: $block-hover-background; }
    ShortcutKey.-disabled { text-style: dim; }
    """

    _footer_width = 0

    def __init__(
        self,
        *,
        id: str | None = None,
        include_app_navigation: bool = True,
        include_palette: bool | None = None,
        compact_actions: Collection[str] | None = None,
    ) -> None:
        palette = include_app_navigation if include_palette is None else include_palette
        super().__init__(id=id, show_command_palette=palette)
        self.include_app_navigation = include_app_navigation
        self.compact_actions = compact_actions

    def _set_rows(self, available: int, local: tuple[int, int] = (0, 0)) -> int:
        app_single, app_double = getattr(self.app, "footer_fit_widths", (0, 0))
        single, double = max(app_single, local[0]), max(app_double, local[1])
        rows = 1 + int(available < single) + int(available < double)
        self.styles.height = rows
        return rows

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
            or (self.show_command_palette and key == app.COMMAND_PALETTE_BINDING)
            or item.node is screen
            or item.binding.action in {"help", "quit"}
        }
        palette_key = app.COMMAND_PALETTE_BINDING if self.show_command_palette else ""
        available = self.size.width or screen.size.width
        compact = self.compact_actions if available < 64 else None
        entries = [
            (_group(binding), active[binding.key], _shortcut_text(app, binding))
            for binding in _visible_bindings(
                (item.binding for item in active.values()), palette_key
            )
            if compact is None or binding.action in compact
        ]
        entries.sort(key=lambda entry: entry[0])
        widths = [(group, label.cell_len + 2) for group, _, label in entries]
        rows = self._set_rows(available, _fit_widths(widths))
        ends = _row_breaks(widths, rows, available)
        start = 0
        for end in ends + (len(entries),) * (rows - len(ends)):
            with Horizontal(classes="shortcut-row"):
                for group, shortcuts in groupby(entries[start:end], key=lambda entry: entry[0]):
                    yield Static(group.label, classes="shortcut-section", markup=False)
                    for _, shortcut, label in shortcuts:
                        yield ShortcutKey(shortcut, label)
            start = end
