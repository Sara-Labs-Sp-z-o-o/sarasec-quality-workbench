"""Preview redacted committed source from a checkout selected by the operator."""

from __future__ import annotations

import asyncio
import os
import re
import subprocess
from pathlib import Path
from threading import Timer

from rich.syntax import Syntax
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Header, Input, Label, Static

from sarasec.core.executor import CommandPolicy, ExecError, find_windows_scanner, resolve_binary
from sarasec.core.text import safe_text
from sarasec.findings.models import RunRecord
from sarasec.findings.normalizer import normalize_path
from sarasec.findings.redaction import redact
from sarasec.tui.footer import ShortcutFooter

_OBJECT_ID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
_MAX_BLOB_BYTES = 64 * 1024
_MAX_LINE_LENGTH = 1024
_CONTEXT_LINES = 12


def preview_revision(record: RunRecord) -> str | None:
    checkout = record.checkout
    if (
        checkout is None
        or checkout.revision_matches is not True
        or checkout.state_before != "clean"
        or checkout.state_after != "clean"
    ):
        return None
    head = checkout.observed_head
    if head and head == record.head_sha == checkout.head_after and _OBJECT_ID.fullmatch(head):
        return head
    return None


def _read_blob(argv: tuple[str, ...], env: dict[str, str]) -> bytes:
    with subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env
    ) as process:
        assert process.stdout is not None
        timer = Timer(5, process.kill)
        timer.daemon = True
        timer.start()
        try:
            contents = process.stdout.read(_MAX_BLOB_BYTES + 1)
            if len(contents) > _MAX_BLOB_BYTES:
                raise ValueError("The committed file exceeds the preview size limit.")
            if process.wait() != 0:
                raise ValueError("The committed file is unavailable or its read timed out.")
            return contents
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()


def read_source_excerpt(
    checkout: Path, revision: str, relative: str, line: int
) -> tuple[str, int, int]:
    root = checkout.expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Choose the checkout root folder.")
    if (
        not _OBJECT_ID.fullmatch(revision)
        or normalize_path(relative) != relative
        or safe_text(relative) != relative
    ):
        raise ValueError("The report does not supply usable source coordinates.")
    if line < 1:
        raise ValueError("The report does not supply a valid source line.")
    search_path = os.pathsep.join(
        entry
        for entry in os.environ.get("PATH", os.defpath).split(os.pathsep)
        if Path(entry).is_absolute()
    )
    if os.name == "nt":
        found = find_windows_scanner("git", search_path, root)
        if found is None:
            raise ValueError("Git was not found on the trusted search path.")
        binary = str(found)
    else:
        policy = CommandPolicy(allowed_binaries=frozenset({"git"}), search_path=search_path)
        try:
            binary = resolve_binary("git", policy, root)
        except ExecError as exc:
            raise ValueError("Git was not found on the trusted search path.") from exc
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(
        GIT_NO_LAZY_FETCH="1",
        GIT_ALLOW_PROTOCOL="",
        GIT_TERMINAL_PROMPT="0",
        GIT_TRACE2="0",
        GIT_TRACE2_EVENT="0",
        GIT_TRACE2_PERF="0",
    )
    prefix = (
        binary,
        "--no-pager",
        "--no-optional-locks",
        "--no-replace-objects",
        "--literal-pathspecs",
        "-C",
        str(root),
    )

    def git(*args: str) -> bytes:
        try:
            return subprocess.run(
                [*prefix, *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=5,
                env=env,
            ).stdout
        except subprocess.CalledProcessError:
            raise ValueError("The committed file is unavailable in this checkout.") from None

    version = re.match(rb"git version (\d+)\.(\d+)", git("version"))
    if version is None or (int(version[1]), int(version[2])) < (2, 46):
        raise ValueError("Source preview requires Git 2.46 or newer to disable lazy fetching.")
    if git("rev-parse", "--is-inside-work-tree", "--show-prefix").strip() != b"true":
        raise ValueError("Choose the checkout root folder.")
    top_level = Path(os.fsdecode(git("rev-parse", "--show-toplevel").rstrip(b"\r\n")))
    if top_level.resolve() != root:
        raise ValueError("Choose the checkout root folder.")
    object_format = git("rev-parse", "--show-object-format").strip()
    if len(revision) != {b"sha1": 40, b"sha256": 64}.get(object_format):
        raise ValueError("The recorded revision does not match this checkout's object format.")
    commit_ref = f"{revision}^{{commit}}"
    resolved = git("rev-parse", "--verify", "--end-of-options", commit_ref).strip()
    if resolved != revision.encode("ascii") or git("cat-file", "-t", revision).strip() != b"commit":
        raise ValueError("The recorded revision is not an exact commit.")
    tree_row = git("ls-tree", "-z", revision, "--", relative)
    metadata, separator, _filename = tree_row.partition(b"\t")
    if not separator or not metadata.startswith((b"100644 blob ", b"100755 blob ")):
        raise ValueError("The committed path is not a regular file.")
    object_id = metadata.rsplit(b" ", 1)[-1].decode("ascii")
    if not _OBJECT_ID.fullmatch(object_id):
        raise ValueError("The committed file has an invalid object ID.")
    size = int(git("cat-file", "-s", object_id))
    if not 0 <= size <= _MAX_BLOB_BYTES:
        raise ValueError("The committed file exceeds the preview size limit.")
    contents = _read_blob((*prefix, "cat-file", "blob", object_id), env)
    if len(contents) != size or b"\x00" in contents:
        raise ValueError("This file is unavailable as a text preview.")
    try:
        text = contents.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        raise ValueError("Only UTF-8 text files can be previewed.") from None
    if any(len(row) > _MAX_LINE_LENGTH for row in text.split("\n")):
        raise ValueError("The committed file has a line that exceeds the preview limit.")
    cleaned = redact(text, max_len=None)
    if cleaned.count("\n") != text.count("\n"):
        raise ValueError("Redaction changed the line numbering. The excerpt is unavailable.")
    lines = cleaned.removesuffix("\n").split("\n") if cleaned else []
    if line > len(lines):
        raise ValueError("The recorded line is outside the committed file.")
    first = max(1, line - _CONTEXT_LINES)
    last = min(len(lines), line + _CONTEXT_LINES)
    return "\n".join(safe_text(row.expandtabs(4)) for row in lines[first - 1 : last]), first, last


class SourceFormScroll(VerticalScroll, can_focus=False):
    pass


class SourcePreviewScreen(Screen[None]):
    AUTO_FOCUS = "#source-checkout"
    BINDINGS = [
        Binding("escape", "back", "Back"),
        Binding("up", "previous_field", show=False, priority=True),
        Binding("down", "next_field", show=False, priority=True),
        Binding("pageup", "page_source(-1)", show=False),
        Binding("pagedown", "page_source(1)", show=False),
    ]
    CSS = """
    #source-preview { height: 1fr; padding: 0 1; }
    #source-preview Static { height: auto; }
    #source-checkout { width: 100%; }
    """

    def __init__(self, path: str, revision: str, line: int) -> None:
        super().__init__()
        self.path = path
        self.revision = revision
        self.line = line
        self.reading = False
        self.quit_requested = False

    def compose(self) -> ComposeResult:
        yield Header()
        with SourceFormScroll(id="source-preview"):
            title = Text(overflow="fold")
            title.append("COMMITTED SOURCE\n", style="bold cyan")
            title.append(f"{safe_text(self.path)}:{self.line}\n", style="bold")
            title.append(f"Revision  {safe_text(self.revision)}\n", style="dim")
            yield Static(title, markup=False)
            yield Label("Checkout root")
            yield Input(str(Path.cwd()), id="source-checkout")
            yield Button("Read committed file", id="read-committed-file")
            yield Static(
                "Reads the local Git object. Source is redacted before display.",
                id="source-status",
                markup=False,
            )
            yield Static("", id="source-excerpt", markup=False)
        yield ShortcutFooter(include_app_navigation=False, include_palette=True)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == "back":
            return not self.reading
        if action in {"next_field", "previous_field"}:
            return self.focused is not None and self.focused.id in {
                "source-checkout",
                "read-committed-file",
            }
        return True

    def action_next_field(self) -> None:
        self.focus_next()

    def action_previous_field(self) -> None:
        self.focus_previous()

    def action_page_source(self, direction: int) -> None:
        viewport = self.query_one("#source-preview", SourceFormScroll)
        if direction > 0:
            viewport.scroll_page_down(animate=False)
        else:
            viewport.scroll_page_up(animate=False)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self.set_focus(self.query_one("#read-committed-file", Button))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "read-committed-file" and not self.reading:
            self.reading = True
            self.refresh_bindings()
            self._read()

    @work(exclusive=True)
    async def _read(self) -> None:
        field = self.query_one("#source-checkout", Input)
        status = self.query_one("#source-status", Static)
        excerpt = self.query_one("#source-excerpt", Static)
        excerpt.update("")
        status.update("Reading the committed file…")
        try:
            if not field.value.strip():
                self.set_focus(field)
                raise ValueError("Enter a checkout root.")
            source, first, last = await asyncio.to_thread(
                read_source_excerpt, Path(field.value), self.revision, self.path, self.line
            )
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as exc:
            status.update(Text(f"Cannot preview source: {safe_text(redact(str(exc), 180))}", "red"))
        else:
            status.update(f"Committed lines {first}–{last} · redacted · PgUp/PgDn scroll")
            excerpt.update(
                Syntax(
                    source,
                    Syntax.guess_lexer(self.path),
                    line_numbers=True,
                    start_line=first,
                    highlight_lines={self.line},
                    word_wrap=True,
                )
            )
            status.scroll_visible(animate=False)
        finally:
            self.reading = False
            if self.quit_requested:
                self.app.call_later(self.app.exit)
            else:
                self.refresh_bindings()

    def defer_quit(self) -> bool:
        if not self.reading:
            return False
        self.quit_requested = True
        self.query_one("#source-status", Static).update("Finishing source read before quitting…")
        return True

    def action_back(self) -> None:
        if not self.reading:
            self.app.pop_screen()
