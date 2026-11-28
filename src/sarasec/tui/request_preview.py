"""Scrollable JSON preview for offline request inspection."""

from rich.syntax import Syntax
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Header, Static

from sarasec.tui.footer import ShortcutFooter


class RequestPreviewScreen(Screen[None]):
    AUTO_FOCUS = "#request-preview"
    BINDINGS = [Binding("escape", "back", "Back")]
    CSS = """
    #request-preview { height: 1fr; padding: 0 1; }
    #request-preview Static { height: auto; }
    """

    def __init__(self, heading: str, body: str) -> None:
        super().__init__()
        self.heading = heading
        self.body = body

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="request-preview"):
            yield Static(self.heading, markup=False)
            yield Static(Syntax(self.body, "json", word_wrap=True), id="request-body", markup=False)
        yield ShortcutFooter()

    def action_back(self) -> None:
        self.app.pop_screen()
