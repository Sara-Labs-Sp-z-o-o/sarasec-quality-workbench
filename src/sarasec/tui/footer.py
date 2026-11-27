"""Clickable shortcut footers with a shared layout across screens."""

from collections.abc import Iterable

from rich.cells import cell_len
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import ActiveBinding, Binding, BindingType
from textual.containers import Horizontal
from textual.events import Click, Resize
from textual.widgets import Footer, Static


def _shortcut_text(app: App[None], binding: Binding) -> Text:
    text = Text(app.get_key_display(binding), style="bold cyan")
    text.append(f" {binding.description}")
    return text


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
        widest = max(widest, sum(_shortcut_text(app, binding).cell_len + 2 for binding in shown))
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
    ShortcutKey { width: auto; height: 1; padding: 0 1; text-wrap: nowrap; }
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
            (active[binding.key], _shortcut_text(app, binding))
            for binding in _visible_bindings(
                (item.binding for item in active.values()), palette_key
            )
        ]
        widths = [cell_len(label.plain) + 2 for _, label in entries]
        total = sum(widths)
        available = self.size.width or self.screen.size.width
        two_rows = self._set_rows(available, total)
        split = len(entries)
        if two_rows and len(entries) > 1:
            split = min(
                range(1, len(entries)),
                key=lambda index: abs(total - 2 * sum(widths[:index])),
            )

        rows = (entries[:split], entries[split:]) if two_rows else (entries,)
        for row in rows:
            with Horizontal(classes="shortcut-row"):
                for shortcut, label in row:
                    yield ShortcutKey(shortcut, label)
