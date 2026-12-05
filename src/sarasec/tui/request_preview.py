"""Scrollable summary and JSON for offline request inspection."""

from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Header, Static

from sarasec.core.text import safe_text
from sarasec.findings.redaction import redact
from sarasec.tui.footer import ShortcutFooter
from sarasec.tui.tables import ResponsiveTable, report_table


def render_request_summary(facts: tuple[tuple[str, object], ...]) -> ResponsiveTable:
    def build(compact: bool) -> Table:
        table = report_table()
        if compact:
            table.add_column("Details", overflow="fold")
        else:
            table.add_column("Field", ratio=4, overflow="fold", style="bold")
            table.add_column("Value", ratio=6, overflow="fold")
        for label, value in facts:
            display = safe_text(redact(str(value), 1000))
            if compact:
                item = Text(f"{label}\n", style="bold", overflow="fold")
                item.append(display, style="not bold")
                table.add_row(item)
            else:
                table.add_row(
                    Text(label),
                    Text(
                        display,
                        justify="right" if isinstance(value, int) else "left",
                        overflow="fold",
                    ),
                )
        return table

    return ResponsiveTable(build)


class RequestPreviewScreen(Screen[None]):
    AUTO_FOCUS = "#request-preview"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("v", "toggle_view", "JSON / summary"),
    ]
    CSS = """
    #request-preview { height: 1fr; padding: 0 1; }
    #request-preview Static { height: auto; }
    """

    def __init__(self, heading: str, body: str, facts: tuple[tuple[str, object], ...]) -> None:
        super().__init__()
        self.heading = heading
        self.body = body
        self.facts = facts

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="request-preview"):
            yield Static(Text(self.heading, style="bold cyan"), markup=False)
            yield Static("Preview only · no request sent", markup=False)
            yield Static(render_request_summary(self.facts), id="request-summary", markup=False)
            raw = Static(Syntax(self.body, "json", word_wrap=True), id="request-body", markup=False)
            raw.display = False
            yield raw
        yield ShortcutFooter(include_app_navigation=False, include_palette=True)

    def action_toggle_view(self) -> None:
        raw = self.query_one("#request-body", Static)
        raw.display = not raw.display
        self.query_one("#request-summary", Static).display = not raw.display
        self.query_one("#request-preview", VerticalScroll).scroll_home(animate=False)

    def action_back(self) -> None:
        self.app.pop_screen()
