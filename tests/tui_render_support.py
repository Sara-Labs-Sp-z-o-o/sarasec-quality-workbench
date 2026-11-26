"""Render terminal content at a fixed width without ANSI color codes."""

from io import StringIO

from rich.console import Console


def render_text(content: object, *, width: int = 100) -> str:
    output = StringIO()
    Console(file=output, width=width, color_system=None).print(content)
    return output.getvalue()
