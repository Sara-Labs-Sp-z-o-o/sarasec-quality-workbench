"""Export a stored run from the terminal workbench."""

from __future__ import annotations

import asyncio
from pathlib import Path

from pygments import token  # type: ignore[import-untyped]
from pygments.style import Style as PygmentsStyle  # type: ignore[import-untyped]
from rich.syntax import PygmentsSyntaxTheme, Syntax
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Header, Input, Label, Markdown, Select, Static

from sarasec.core.text import safe_text
from sarasec.findings.export import ExportError, ExportFormat, export
from sarasec.findings.models import RunRecord
from sarasec.findings.redaction import redact
from sarasec.tui.footer import ShortcutFooter

PREVIEW_LIMIT = 16_000

FORMATS = (
    ("Markdown report", ExportFormat.MARKDOWN),
    ("Agent brief (JSON)", ExportFormat.AGENT_JSON),
    ("Full run record (JSON)", ExportFormat.JSON),
    ("SARIF", ExportFormat.SARIF),
    ("CI summary", ExportFormat.SUMMARY),
)

MARKDOWN_FORMATS = {ExportFormat.MARKDOWN, ExportFormat.SUMMARY}
DEFAULT_FILENAMES = {
    ExportFormat.MARKDOWN: "sarasec-report.md",
    ExportFormat.SUMMARY: "sarasec-ci-summary.md",
    ExportFormat.AGENT_JSON: "sarasec-agent-brief.json",
    ExportFormat.JSON: "sarasec-run.json",
    ExportFormat.SARIF: "sarasec-report.sarif",
}


class VSCodeDark(PygmentsStyle):  # type: ignore[misc]
    """Familiar VS Code Dark+ colors for JSON tokens."""

    background_color = "#1e1e1e"
    styles = {
        token.Text: "#d4d4d4",
        token.Punctuation: "#d4d4d4",
        token.Name.Tag: "#9cdcfe",
        token.String: "#ce9178",
        token.Number: "#b5cea8",
        token.Keyword: "#569cd6",
    }


def write_text_export(content: str, destination: Path, default_filename: str) -> Path:
    if destination.is_symlink() or destination.is_junction():
        raise ExportError("choose a destination that is not a symbolic link or junction")
    if destination.is_dir():
        destination = destination / default_filename
    # Exclusive creation also refuses existing symlinks and never overwrites a file.
    with destination.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    return destination


def _write_report(record: RunRecord, fmt: ExportFormat, destination: Path) -> Path:
    return write_text_export(export(record, fmt), destination, DEFAULT_FILENAMES[fmt])


class ExportFormScroll(VerticalScroll, can_focus=False):
    """Scroll the form while keeping its container out of the focus order."""


class ExportScreen(Screen[None]):
    """Choose a format and explicitly save a copy of a stored report."""

    AUTO_FOCUS = "#export-format"
    BINDINGS = [
        Binding("escape", "back", "Back", priority=True),
        Binding("down", "next_field", show=False, priority=True),
        Binding("up", "previous_field", show=False, priority=True),
    ]
    CSS = """
    #export-content { height: 1fr; padding: 0 1; }
    #export-intro, #export-help, #export-status { height: auto; }
    #export-format, #export-path { width: 100%; }
    #export-actions { height: auto; margin-top: 1; }
    #export-preview { margin-left: 1; }
    """

    def __init__(self, record: RunRecord) -> None:
        super().__init__()
        self.record = record
        self.busy = False
        self.quit_requested = False
        evaluated = record.verdict is not None
        self.default_filename = DEFAULT_FILENAMES[
            ExportFormat.MARKDOWN if evaluated else ExportFormat.JSON
        ]
        self.format_select = Select(
            FORMATS if evaluated else (FORMATS[2],),
            value=ExportFormat.MARKDOWN if evaluated else ExportFormat.JSON,
            allow_blank=False,
            id="export-format",
        )

    def compose(self) -> ComposeResult:
        yield Header()
        with ExportFormScroll(id="export-content"):
            yield Static(
                f"EXPORT RUN · {safe_text(redact(self.record.run_id, 120))}",
                id="export-intro",
                markup=False,
            )
            yield Label("Format")
            yield self.format_select
            if self.record.verdict is None:
                yield Static("Policy was not evaluated. Only the full JSON record is available.")
            yield Label("Destination file or existing folder")
            yield Input(value=self.default_filename, id="export-path")
            yield Static(
                "Relative paths start from the directory where you launched SaraSec. "
                "A folder uses the suggested filename. Choose a real file or folder. "
                "Existing files are never overwritten.",
                id="export-help",
            )
            with Horizontal(id="export-actions"):
                yield Button("Save report", id="export-save")
                yield Button("Preview", id="export-preview")
            yield Static("", id="export-status", markup=False)
        yield ShortcutFooter()

    def action_back(self) -> None:
        self.app.pop_screen()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in {"back", "next_field", "previous_field"}:
            return not (self.busy or self.quit_requested or self.format_select.expanded)
        return True

    def action_next_field(self) -> None:
        self.focus_next()

    def action_previous_field(self) -> None:
        self.focus_previous()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "export-path":
            event.stop()
            if not (self.busy or self.quit_requested):
                self.focus_next()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select is not self.format_select or not isinstance(event.value, ExportFormat):
            return
        field = self.query_one("#export-path", Input)
        new_default = DEFAULT_FILENAMES[event.value]
        if field.value == self.default_filename:
            field.value = new_default
        self.default_filename = new_default

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if self.busy or self.quit_requested:
            return
        if event.button.id == "export-preview":
            self._preview_report()
        if event.button.id == "export-save":
            self._save_report(event.button)

    def defer_quit(self) -> bool:
        if not self.busy:
            return False
        self.quit_requested = True
        for control in self.query("#export-format, #export-path, #export-actions Button"):
            control.disabled = True
        status = self.query_one("#export-status", Static)
        status.update("Finishing the export before quitting…")
        status.scroll_visible(animate=False)
        return True

    def _finish_operation(self) -> None:
        self.busy = False
        if self.quit_requested:
            self.app.call_later(self.app.exit)
        else:
            self.refresh_bindings()

    @work
    async def _preview_report(self) -> None:
        if self.busy:
            return
        fmt = self.format_select.value
        if not isinstance(fmt, ExportFormat):
            return
        status = self.query_one("#export-status", Static)
        self.busy = True
        self.refresh_bindings()
        try:
            content = await asyncio.to_thread(export, self.record, fmt)
        except ExportError as exc:
            status.update(f"Cannot preview: {safe_text(redact(str(exc), 300))}")
            status.scroll_visible(animate=False)
        else:
            if not self.quit_requested:
                self.app.push_screen(ReportPreviewScreen(fmt, content))
            else:
                status.update("Preview finished. Quitting…")
        finally:
            self._finish_operation()

    @work
    async def _save_report(self, button: Button) -> None:
        if self.busy:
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
        self.busy = True
        field.disabled = selector.disabled = button.disabled = True
        self.refresh_bindings()
        try:
            destination = Path(field.value.strip()).expanduser().absolute()
            destination = await asyncio.to_thread(_write_report, self.record, fmt, destination)
        except FileExistsError:
            status.update("That destination already exists. Choose a different file.")
        except FileNotFoundError:
            status.update("The destination folder does not exist. Choose an existing folder.")
        except (ExportError, OSError, RuntimeError, ValueError) as exc:
            status.update(f"Cannot export: {safe_text(redact(str(exc), 300))}")
        else:
            status.update(f"Saved {fmt.value} report to {safe_text(str(destination))}")
        finally:
            if not self.quit_requested:
                field.disabled = selector.disabled = button.disabled = False
                field.focus()
                status.scroll_visible(animate=False)
            self._finish_operation()


class ReportPreviewScreen(Screen[None]):
    """Read the selected export as text without choosing a file."""

    BINDINGS = [Binding("escape", "back", "Back"), Binding("v", "toggle_view", "Source / rendered")]
    CSS = """
    #report-preview { height: 1fr; padding: 0 1; overflow-x: hidden; }
    #report-preview-title, #report-preview-body, #report-preview-markdown {
        width: 1fr;
        height: auto;
    }
    """

    def __init__(self, fmt: ExportFormat, content: str) -> None:
        super().__init__()
        self.fmt = fmt
        self.rendered = fmt in MARKDOWN_FORMATS
        self.title_text = f"REPORT PREVIEW · {fmt.value}"
        if len(content) > PREVIEW_LIMIT:
            self.title_text += " · shortened for display; Save writes the full report"
        self.body = "\n".join(safe_text(line) for line in content[:PREVIEW_LIMIT].split("\n"))

    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="report-preview"):
            title = self.title_text + (" · rendered" if self.rendered else "")
            yield Static(Text(title, overflow="fold"), id="report-preview-title")
            if self.fmt in MARKDOWN_FORMATS:
                yield Static(Text(self.body, overflow="fold"), id="report-preview-body")
                yield Markdown(self.body, id="report-preview-markdown", open_links=False)
            else:
                yield Static(
                    Syntax(
                        self.body, "json", theme=PygmentsSyntaxTheme(VSCodeDark), word_wrap=True
                    ),
                    id="report-preview-body",
                )
        yield ShortcutFooter()

    def on_mount(self) -> None:
        self.query_one("#report-preview-body", Static).display = not self.rendered
        self.query_one("#report-preview", VerticalScroll).focus()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "toggle_view":
            return self.fmt in MARKDOWN_FORMATS
        return True

    def action_toggle_view(self) -> None:
        self.rendered = not self.rendered
        self.query_one("#report-preview-body", Static).display = not self.rendered
        self.query_one("#report-preview-markdown", Markdown).display = self.rendered
        mode = "rendered" if self.rendered else "source"
        self.query_one("#report-preview-title", Static).update(
            Text(f"{self.title_text} · {mode}", overflow="fold")
        )
        self.query_one("#report-preview", VerticalScroll).scroll_home(animate=False)

    def action_back(self) -> None:
        self.app.pop_screen()
