"""Export a stored run from the terminal workbench."""

from __future__ import annotations

import asyncio
from pathlib import Path

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Footer, Header, Input, Label, Select, Static

from sarasec.core.text import safe_text
from sarasec.findings.export import ExportError, ExportFormat, export
from sarasec.findings.models import RunRecord
from sarasec.findings.redaction import redact

FORMATS = (
    ("Markdown report", ExportFormat.MARKDOWN),
    ("Agent brief (JSON)", ExportFormat.AGENT_JSON),
    ("Full run record (JSON)", ExportFormat.JSON),
    ("SARIF", ExportFormat.SARIF),
    ("CI summary", ExportFormat.SUMMARY),
)


def _write_report(record: RunRecord, fmt: ExportFormat, destination: Path) -> None:
    # Generate the complete report before opening the destination.
    content = export(record, fmt)
    # Exclusive creation also refuses existing symlinks and never overwrites a file.
    with destination.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


class ExportScreen(Screen[None]):
    """Choose a format and explicitly save a copy of a stored report."""

    BINDINGS = [Binding("escape", "back", "Back", priority=True)]
    CSS = """
    #export-content { height: 1fr; padding: 0 1; }
    #export-intro, #export-help, #export-status { height: auto; }
    #export-format, #export-path { width: 100%; }
    #export-save { margin-top: 1; }
    """

    def __init__(self, record: RunRecord) -> None:
        super().__init__()
        self.record = record
        self.saving = False
        evaluated = record.verdict is not None
        self.format_select = Select(
            FORMATS if evaluated else (FORMATS[2],),
            value=ExportFormat.MARKDOWN if evaluated else ExportFormat.JSON,
            allow_blank=False,
            id="export-format",
        )

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="export-content"):
            yield Static(
                f"EXPORT RUN · {safe_text(redact(self.record.run_id, 120))}",
                id="export-intro",
                markup=False,
            )
            yield Label("Format")
            yield self.format_select
            if self.record.verdict is None:
                yield Static("Policy was not evaluated. Only the full JSON record is available.")
            yield Label("Destination file")
            yield Input(placeholder="Use an existing report folder", id="export-path")
            yield Static(
                "Relative paths start from the directory where you launched SaraSec. "
                "Existing files are never overwritten.",
                id="export-help",
            )
            yield Button("Save report", id="export-save")
            yield Static("", id="export-status", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#export-format", Select).focus()

    def action_back(self) -> None:
        self.app.pop_screen()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "back":
            return not self.saving and not self.format_select.expanded
        return True

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "export-save" or self.saving:
            return
        field = self.query_one("#export-path", Input)
        selector = self.format_select
        status = self.query_one("#export-status", Static)
        if not field.value.strip():
            status.update("Enter a destination file.")
            field.focus()
            return
        fmt = selector.value
        if not isinstance(fmt, ExportFormat):
            return
        self.saving = True
        field.disabled = selector.disabled = event.button.disabled = True
        self.refresh_bindings()
        try:
            destination = Path(field.value.strip()).expanduser().absolute()
            await asyncio.to_thread(_write_report, self.record, fmt, destination)
        except FileExistsError:
            status.update("That destination already exists. Choose a different file.")
        except FileNotFoundError:
            status.update("The destination folder does not exist. Choose an existing folder.")
        except (ExportError, OSError, RuntimeError, ValueError) as exc:
            status.update(f"Cannot export: {safe_text(redact(str(exc), 300))}")
        else:
            status.update(f"Saved {fmt.value} report to {safe_text(str(destination))}")
        finally:
            self.saving = False
            field.disabled = selector.disabled = event.button.disabled = False
            field.focus()
            self.refresh_bindings()
            status.scroll_visible(animate=False)
