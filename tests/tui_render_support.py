"""Shared helpers for headless Textual tests."""

import asyncio
from io import StringIO

from rich.console import Console
from textual.app import App


def render_text(content: object, *, width: int = 100) -> str:
    output = StringIO()
    Console(file=output, width=width, color_system=None).print(content)
    return output.getvalue()


async def quit_with_ctrl_q(app: App[None]) -> None:
    """Send Ctrl+Q without waiting for the animator that app shutdown stops."""
    assert app.is_running
    app.simulate_key("ctrl+q")
    async with asyncio.timeout(5):
        while app.is_running:
            await asyncio.sleep(0.01)
