"""Capture this draft's real Textual footer from the GitHub Actions runner."""

import base64
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from test_tui import register_demo

from sarasec.tui.app import WorkbenchApp
from sarasec.tui.models import RegistryTargetSource


def _footer_crop(svg: str) -> str:
    view_box = re.search(r'viewBox="0 0 ([0-9.]+) ([0-9.]+)"', svg)
    assert view_box is not None
    height = float(view_box[2])
    return svg.replace(view_box[0], f'viewBox="0 {height - 66} 1238 66"', 1)


async def test_capture_footer(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    if os.environ.get("RUNNER_OS") != "Linux" or sys.version_info[:2] != (3, 12):
        pytest.skip("One-time capture on the Linux 3.12 runner")
    chrome = shutil.which("google-chrome")
    assert chrome is not None
    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter")
        targets = app.export_screenshot()
        await pilot.press("p")
        plan_narrow = app.export_screenshot()
        await pilot.resize_terminal(240, 24)
        await pilot.pause()
        plan_wide = app.export_screenshot()

    images = (
        ("Targets · 100 columns", targets),
        ("Plan · 100 columns", plan_narrow),
        ("Plan · 240 columns (left edge)", plan_wide),
    )
    panels = "".join(
        f"<section><p>{label}</p>{_footer_crop(svg)}</section>" for label, svg in images
    )
    html = tmp_path / "footer.html"
    html.write_text(
        '<meta charset="utf-8">'
        "<style>body{margin:8px;background:#1c1c1c;color:#ddd;font:15px sans-serif}"
        "p{margin:5px 0 2px}svg{display:block;width:1238px;height:66px}</style>"
        + panels,
        encoding="utf-8",
    )
    screenshot = tmp_path / "footer.png"
    subprocess.run(
        [
            chrome,
            "--headless",
            "--no-sandbox",
            "--disable-gpu",
            "--hide-scrollbars",
            "--window-size=1254,302",
            f"--user-data-dir={tmp_path / 'chrome'}",
            f"--screenshot={screenshot}",
            html.as_uri(),
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    encoded = base64.b64encode(screenshot.read_bytes()).decode("ascii")
    with capsys.disabled():
        for index in range(0, len(encoded), 1000):
            print(f"SARASEC_FOOTER_PNG {encoded[index : index + 1000]}")
