"""Exercise the TUI with real synthetic registry entries and keyboard input."""

import asyncio
import json
import os
import re
import runpy
import select
import shutil
import socket
import subprocess
import sys
import sysconfig
import threading
from collections.abc import Callable
from pathlib import Path
from time import monotonic, sleep
from typing import Any
from xml.etree import ElementTree

import pytest
import yaml
from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.geometry import Offset
from textual.pilot import Pilot
from textual.screen import Screen
from textual.widgets import Button, Input, ListItem, ListView, Select, Static
from tui_render_support import quit_with_ctrl_q, render_text
from typer.testing import CliRunner

from sarasec.cli.app import app as cli_app
from sarasec.config.loader import load_manifest
from sarasec.core.executor import sandbox_available
from sarasec.core.store import Store
from sarasec.plugins.registry import Availability, InstalledPlugin, PluginRegistry, RegistryError
from sarasec.tui import diagnostics, target_registration
from sarasec.tui.app import HelpScreen, WorkbenchApp
from sarasec.tui.footer import ShortcutFooter, ShortcutKey
from sarasec.tui.models import RegistryTargetSource, Target
from sarasec.tui.target_registration import TargetRegistrationScreen

_ON_GITHUB_ACTIONS = os.environ.get("GITHUB_ACTIONS") == "true"


def test_readme_screenshot_gallery_links_to_pngs() -> None:
    repo = Path(__file__).resolve().parents[1]
    readme = (repo / "README.md").read_text(encoding="utf-8")
    gallery = "docs/assets/screenshots/"
    images = re.findall(r"!\[[^\]]+\]\((docs/assets/screenshots/[^)]+)\)", readme)
    assert {
        gallery + name
        for name in (
            "01-targets.png",
            "02-modules.png",
            "03-run.png",
            "04-findings.png",
            "05-finding-detail.png",
        )
    }.issubset(images)
    for image in images:
        assert (repo / image).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"), image


@pytest.mark.parametrize("review_set", (False, True))
def test_demo_capture_exports_the_expected_screens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, review_set: bool
) -> None:
    repo = Path(__file__).resolve().parents[1]
    demo = repo / "examples/demo_tui_findings.py"
    args = [str(demo), "--screenshots", str(tmp_path)]
    if review_set:
        args.append("--review-set")
    monkeypatch.setattr(sys, "argv", args)
    original_which = shutil.which
    original_run = subprocess.run
    screens = {}

    def render(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes | str]:
        if args[0] != "mock-rsvg-convert":
            return original_run(args, **kwargs)
        assert args[1] == "--output"
        svg = kwargs["input"]
        assert isinstance(svg, bytes)
        screens[Path(args[2]).name] = svg.decode()
        return subprocess.CompletedProcess(args, 0)

    def find_rasterizer(command: str) -> str | None:
        return "mock-rsvg-convert" if command == "rsvg-convert" else original_which(command)

    monkeypatch.setattr(shutil, "which", find_rasterizer)
    monkeypatch.setattr(subprocess, "run", render)
    runpy.run_path(str(demo), run_name="__main__")
    expected = ["01-targets.png", "02-modules.png", "03-run.png"]
    if review_set:
        expected.extend(
            [
                "10-plan-configuration.png",
                "11-comparison-inputs.png",
                "12-history.png",
                "13-compare.png",
                "14-compare-changes.png",
                "15-compare-counts.png",
            ]
        )
    assert list(screens) == [*expected, "04-findings.png", "05-finding-detail.png"]
    assert "examples/targets/demo/sarasec.yaml" in screens["01-targets.png"]
    assert all(str(repo).replace(" ", "&#160;") not in svg for svg in screens.values())
    assert "quality.ruff" in screens["02-modules.png"]
    assert "security.sast" in screens["02-modules.png"]
    assert "gate" in screens["02-modules.png"]
    if review_set:
        setup = ElementTree.fromstring(screens["11-comparison-inputs.png"])
        rendered = "".join(
            node.text or "" for node in setup.iter("{http://www.w3.org/2000/svg}text")
        ).replace("\xa0", " ")
        assert "b" * 40 in rendered
        assert "Manually entered head is unverified" in rendered
        assert "Exported baseline JSON instead of a stored run" in rendered
        assert "Diff from git diff" in rendered
        assert "Rename list from git diff" in rendered
        assert "Path to a rename list" in rendered
        assert "Reading current checkout" not in rendered
    assert "PLAN&#160;PREVIEW" in screens["03-run.png"]
    assert "regressed" in screens["04-findings.png"]
    assert "REMEDIATION" in screens["05-finding-detail.png"]


def register_demo(tmp_path: Path) -> tuple[Store, Path]:
    source = Path("examples/targets/demo/sarasec.yaml")
    manifest = tmp_path / "target.yaml"
    manifest.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    loaded = load_manifest(manifest)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, manifest, loaded.digest
    )
    return store, manifest


def _wait_for_terminal_frame(fd: int | socket.socket, read: Callable[[], bytes]) -> None:
    deadline = monotonic() + 15
    output = bytearray()
    while monotonic() < deadline:
        readable, _, _ = select.select([fd], [], [], 0.1)
        if not readable:
            continue
        try:
            data = read()
        except OSError:
            break
        if not data:
            break
        output.extend(data)
        if b"SaraSec Quality Workbench" in output and b"Quit" in output:
            return
        if len(output) > 160_000:
            break
    pytest.fail(f"the installed TUI did not render its first screen: {bytes(output[-900:])!r}")


def _wait_for_terminal_exit(
    fd: int | socket.socket, read: Callable[[], bytes], running: Callable[[], bool]
) -> None:
    deadline = monotonic() + 10
    while running() and monotonic() < deadline:
        readable, _, _ = select.select([fd], [], [], 0.1)
        if readable:
            try:
                if read():
                    continue
            except OSError:
                pass
            sleep(0.05)
    assert not running(), "Ctrl+Q did not close the installed TUI"


def test_installed_tui_launches_in_a_terminal() -> None:
    name = "sarasec.exe" if sys.platform == "win32" else "sarasec"
    entrypoint = Path(sysconfig.get_path("scripts")) / name
    assert entrypoint.is_file(), f"missing installed entry point: {entrypoint}"
    env = {
        key: value
        for key, value in os.environ.items()
        if not (key == "TEXTUAL" or key.startswith("TEXTUAL_"))
    }
    env["TERM"] = "xterm-256color"
    if sys.platform == "win32":
        import importlib

        winpty = importlib.import_module("winpty")
        console = winpty.PTY(100, 24, backend=winpty.Backend.ConPTY)
        env_block = "\0".join(f"{key}={value}" for key, value in env.items()) + "\0"
        # ConPTY joins the executable and arguments into a Windows command line.
        executable = subprocess.list2cmdline([str(entrypoint)])
        assert console.spawn(executable, cmdline="tui", env=env_block)
        terminal = winpty.PtyProcess(console)
        try:
            # The pinned PtyProcess forwards console bytes through this local socket.
            output = terminal.fileobj
            _wait_for_terminal_frame(output, lambda: bytes(output.recv(8192)))
            terminal.write("\x11")  # Ctrl+Q
            _wait_for_terminal_exit(output, lambda: bytes(output.recv(8192)), console.isalive)
            assert terminal.exitstatus == 0
        finally:
            terminal.close(force=True)
        return

    import fcntl
    import pty
    import struct
    import termios

    master, slave = pty.openpty()
    try:
        with os.fdopen(slave, "r+b", buffering=0) as child_terminal:
            fcntl.ioctl(child_terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
            child = subprocess.Popen(
                [str(entrypoint), "tui"],
                stdin=child_terminal,
                stdout=child_terminal,
                stderr=child_terminal,
                env=env,
            )
        with child as process:
            try:
                _wait_for_terminal_frame(master, lambda: os.read(master, 8192))
                os.write(master, b"\x11")  # Ctrl+Q
                _wait_for_terminal_exit(
                    master, lambda: os.read(master, 8192), lambda: process.poll() is None
                )
                assert process.returncode == 0
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        os.close(master)


async def test_empty_registry(tmp_path: Path) -> None:
    app = WorkbenchApp(RegistryTargetSource(Store(tmp_path / "state")))
    async with app.run_test(size=(80, 24)):
        assert "No targets registered" in str(app.query_one("#status", Static).render())
        assert app.query_one("#profile", Select).disabled


async def test_target_profile_help_and_quit(tmp_path: Path) -> None:
    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter")
        assert app.selected_target is not None
        assert app.selected_target.id == "demo-app"
        select = app.query_one("#profile", Select)
        assert select.value == "standard"
        select.focus()
        await pilot.press("enter", "down", "enter")
        assert select.value != "standard"
        assert select.value in app.selected_target.profiles
        await pilot.press("question_mark")
        assert isinstance(app.screen, HelpScreen)
        commands = str(app.screen.query_one("#help-cli", Static).content)
        assert "sarasec plan --target <id> --profile <profile> --dry-run" in commands
        assert "sarasec runs show <run-id> --json" in commands
        assert "sarasec export --run-id <run-id> --format json --out <new-file>" in commands
        await pilot.press("escape")
        assert not isinstance(app.screen, HelpScreen)
        await quit_with_ctrl_q(app)


@pytest.mark.parametrize("screen", ["help", "history"])
async def test_ctrl_q_quits_from_other_screens(tmp_path: Path, screen: str) -> None:
    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter")
        await pilot.press("question_mark" if screen == "help" else "h")
        await quit_with_ctrl_q(app)


async def test_ctrl_q_quits_with_text_input_focused(tmp_path: Path) -> None:
    class InputScreen(Screen[None]):
        def compose(self) -> ComposeResult:
            yield Input()

    app = WorkbenchApp(RegistryTargetSource(Store(tmp_path / "state")))
    async with app.run_test(size=(80, 24)) as pilot:
        await app.push_screen(InputScreen())
        field = app.screen.query_one(Input)
        field.focus()
        await pilot.press("q")
        assert field.value == "q"
        await quit_with_ctrl_q(app)


async def test_selection_reaches_profile_in_short_terminal(tmp_path: Path) -> None:
    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 10)) as pilot:
        await pilot.press("down", "enter")
        await pilot.pause()
        await pilot.wait_for_scheduled_animations()
        profile = app.query_one("#profile", Select)
        content = app.query_one("#content")
        assert app.selected_target is not None
        assert app.focused is profile
        assert content.region.contains_region(profile.region)
        await pilot.press("enter")
        assert profile.expanded


async def test_stale_mouse_position_after_resize(tmp_path: Path) -> None:
    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 30)) as pilot:
        app.mouse_position = Offset(20, 20)
        await pilot.resize_terminal(80, 10)
        await pilot.pause()
        assert not app.query_one(ListItem).is_mouse_over
        await pilot.press("down", "enter")
        assert app.selected_target is not None


async def test_invalid_manifest_is_not_offered_as_ready(tmp_path: Path) -> None:
    store, manifest = register_demo(tmp_path)
    manifest.write_text("schema_version: invalid", encoding="utf-8")
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter")
        selection = app.query_one("#selection", Static)
        async with asyncio.timeout(5):
            while "Invalid:" not in str(selection.render()):
                await pilot.pause(0.02)
        assert app.query_one("#profile", Select).disabled


@pytest.mark.parametrize("error", [RuntimeError("symlink loop"), OSError("resolution failed")])
async def test_manifest_resolution_failure_is_visible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    store, manifest = register_demo(tmp_path)
    original_resolve = Path.resolve

    def resolve(path: Path, strict: bool = False) -> Path:
        if path == manifest:
            raise error
        return original_resolve(path, strict=strict)

    monkeypatch.setattr(Path, "resolve", resolve)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.press("down", "enter")
        assert "cannot resolve manifest path" in str(app.query_one("#selection", Static).render())
        assert app.query_one("#profile", Select).disabled


def test_changed_identity_requires_registration(tmp_path: Path) -> None:
    store, manifest = register_demo(tmp_path)
    manifest.write_text(manifest.read_text().replace("id: demo-app", "id: other"))
    target = RegistryTargetSource(store).list_targets()[0]
    assert target.error is not None and "identity changed" in target.error


def test_cli_exposes_tui() -> None:
    result = CliRunner().invoke(cli_app, ["--help"])
    assert result.exit_code == 0
    assert "tui" in result.output


async def test_registry_error_is_visible(tmp_path: Path) -> None:
    state = tmp_path / "file"
    state.write_text("not a directory")
    app = WorkbenchApp(RegistryTargetSource(Store(state)))
    async with app.run_test(size=(80, 24)):
        assert "Unable to load target registry" in str(app.query_one("#status", Static).render())


async def test_command_palette_opens(tmp_path: Path) -> None:
    app = WorkbenchApp(RegistryTargetSource(Store(tmp_path / "state")))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("ctrl+p")
        assert len(app.screen_stack) == 2
        await pilot.press("escape")
        assert len(app.screen_stack) == 1


async def test_modules_preview_navigation_and_rollback(tmp_path: Path) -> None:
    from textual.widgets import DataTable

    from sarasec.tui.modules import DiffScreen, DiscardScreen, ModulesScreen

    store, manifest = register_demo(tmp_path)
    original = manifest.read_bytes()
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter", "m")
        assert isinstance(app.screen, ModulesScreen)
        screen = app.screen
        table = screen.query_one(DataTable)
        assert table.row_count == len(screen.keys)
        initial = screen.draft.mode("quality.ruff")[0]
        await pilot.press("space")
        assert screen.draft.mode("quality.ruff")[0] != initial
        assert manifest.read_bytes() == original
        await pilot.press("d")
        assert isinstance(app.screen, DiffScreen)
        await pilot.press("escape")
        await pilot.press("escape")
        assert isinstance(app.screen, DiscardScreen)
        await pilot.press("n")
        assert isinstance(app.screen, ModulesScreen)
        await pilot.press("r")
        assert isinstance(app.screen, DiscardScreen)
        await pilot.press("y")
        assert screen.draft.diff() == ""
        await pilot.press("escape")
        assert not isinstance(app.screen, ModulesScreen)
    assert manifest.read_bytes() == original


async def test_saved_module_revision_is_local_and_restorable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sarasec.core.module_config import ModuleConfiguration
    from sarasec.tui.modules import GateConfirmationScreen, ModulesScreen, RevisionScreen

    monkeypatch.setattr("sarasec.core.module_config.in_ci_job", lambda: False)
    store, manifest = register_demo(tmp_path)
    monkeypatch.setenv("SARASEC_HOME", str(store.home))
    original = manifest.read_bytes()
    target = "demo-app"
    runner = CliRunner()
    config = ModuleConfiguration(store, target)

    def cli_plan(*selection: str) -> dict[str, object]:
        result = runner.invoke(cli_app, ["plan", "--json", *selection])
        assert result.exit_code == 0, result.output
        return dict(json.loads(result.output))

    base_plan = cli_plan("--manifest", str(manifest))
    app = WorkbenchApp(RegistryTargetSource(store))

    async def wait_for_view(
        pilot: Pilot[None], view: type[GateConfirmationScreen | RevisionScreen], selector: str
    ) -> None:
        async with asyncio.timeout(5):
            screen = pilot.app.screen
            while not (isinstance(screen, view) and screen.is_mounted and screen.query(selector)):
                await pilot.pause(0.02)
                screen = pilot.app.screen

    async def confirm(pilot: Pilot[None], owner: str) -> None:
        await wait_for_view(pilot, GateConfirmationScreen, "#confirm-gates")
        screen = pilot.app.screen
        assert isinstance(screen, GateConfirmationScreen)
        field = screen.query_one("#gate-policy-owner", Input)
        button = screen.query_one("#confirm-gates", Button)
        field.value = owner
        async with asyncio.timeout(5):
            while button.disabled or not field.has_focus:
                await pilot.pause(0.02)
        assert screen.query_one("#gate-confirmation").region.contains_region(button.region)
        if pilot.app.size.height == 10:
            details = screen.query_one("#gate-details", VerticalScroll)
            async with asyncio.timeout(5):
                while details.max_scroll_y <= 0:
                    await pilot.pause(0.02)
            await pilot.press("pagedown")
            async with asyncio.timeout(5):
                while details.scroll_target_y <= 0:
                    await pilot.pause(0.02)
            assert field.has_focus
        await pilot.press("enter", "enter")

    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.press("down", "enter", "m", "space", "ctrl+s")
        await wait_for_view(pilot, GateConfirmationScreen, "#confirm-gates")
        assert isinstance(app.screen, GateConfirmationScreen)
        assert "quality.ruff" in str(app.screen.query_one(Static).render())
        assert app.screen.query_one("#confirm-gates", Button).disabled
        await pilot.press("escape")
        assert not config.load().revisions
        await pilot.press("ctrl+s")
        await confirm(pilot, "[/Quality Team]")
        screen = app.screen
        assert isinstance(screen, ModulesScreen)
        assert not screen.draft.diff()
        assert "Saved local revision" in str(screen.query_one("#module-status", Static).render())
        first_mode = screen.draft.mode("quality.ruff")[0]
        await pilot.press("space", "ctrl+s", "escape")

    state = config.load(history=True)
    newest, oldest = state.revisions
    assert oldest.policy_owner == "[/Quality Team]"
    assert newest.policy_owner is None
    local_plan = cli_plan("--target", target)
    assert local_plan["manifest_digest"] == state.effective.digest
    assert local_plan["manifest_digest"] != base_plan["manifest_digest"]
    assert cli_plan("--manifest", str(manifest)) == base_plan
    assert (
        cli_plan("--target", target, "--context", "pull_request")["manifest_digest"]
        == (base_plan["manifest_digest"])
    )
    monkeypatch.setattr("sarasec.core.module_config.in_ci_job", lambda: True)
    assert cli_plan("--target", target)["manifest_digest"] == base_plan["manifest_digest"]
    monkeypatch.setattr("sarasec.core.module_config.in_ci_job", lambda: False)

    reopened = WorkbenchApp(RegistryTargetSource(store))
    async with reopened.run_test(size=(100, 30)) as pilot:
        await pilot.press("down", "enter", "m", "r")
        await wait_for_view(pilot, RevisionScreen, "#restore-revision")
        assert isinstance(reopened.screen, RevisionScreen)
        preview = reopened.screen.query_one("#revision-preview", Static)
        restore = reopened.screen.query_one("#restore-revision", Button)
        async with asyncio.timeout(5):
            while restore.disabled:
                await pilot.pause(0.02)
            assert "revision" in str(preview.render())
            restore.focus()
            await pilot.press("enter")
        await wait_for_view(pilot, GateConfirmationScreen, "#confirm-gates")
        await pilot.resize_terminal(80, 10)
        await confirm(pilot, "Local Maintainer")
        assert isinstance(reopened.screen, ModulesScreen)
        assert reopened.screen.draft.mode("quality.ruff")[0] == first_mode
    restored, *previous = config.load(history=True).revisions
    assert previous == [newest, oldest]
    assert restored.id > newest.id
    assert restored.settings_json == oldest.settings_json
    assert restored.policy_owner == "Local Maintainer"
    assert manifest.read_bytes() == original


def test_module_draft_respects_schema_modes_and_integrations(demo_manifest: Path) -> None:
    from sarasec.core.modules import INTEGRATIONS, MODULES
    from sarasec.tui.modules import ModuleDraft

    draft = ModuleDraft(load_manifest(demo_manifest).manifest)
    for spec in MODULES:
        for _ in spec.allowed_modes:
            draft.cycle(spec.key)
            assert draft.mode(spec.key)[0] in {mode.value for mode in spec.allowed_modes}
    for name in INTEGRATIONS:
        key = f"integrations.{name}"
        old = draft.mode(key)[0]
        draft.cycle(key)
        assert draft.mode(key)[0] != old
    draft.manifest()
    draft.reset()
    assert draft.diff() == ""


async def test_modules_search_in_short_terminal(tmp_path: Path) -> None:
    from textual.widgets import DataTable, Input

    from sarasec.tui.modules import ModulesScreen

    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 10)) as pilot:
        await pilot.press("down", "enter", "m")
        assert isinstance(app.screen, ModulesScreen)
        screen = app.screen
        table = screen.query_one(DataTable)
        await pilot.pause()
        assert screen.query_one("#modules-content").region.contains_region(table.region)
        await pilot.press("slash")
        assert screen.query_one(Input).has_focus
        await pilot.press(*"posthog")
        assert screen.visible_keys == ["signals.posthog"]
        await pilot.press("tab", "space")
        assert screen.draft.mode("signals.posthog")[0] == "advisory"
        await pilot.press("space")
        assert screen.draft.mode("signals.posthog")[0] == "off"


async def test_keyboard_quick_start_inspects_a_real_finding_and_exports_a_brief(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sarasec.findings.export import ExportFormat, export
    from sarasec.findings.models import BaselineRelation, RunRecord
    from sarasec.tui.export import DEFAULT_FILENAMES, ExportScreen
    from sarasec.tui.findings import FindingScreen, ResultsScreen
    from sarasec.tui.modules import ModulesScreen
    from sarasec.tui.plan import PlanScreen
    from sarasec.tui.run import RunScreen

    if sys.platform != "win32" and not sandbox_available():
        if sys.platform == "linux" and _ON_GITHUB_ACTIONS:
            pytest.fail("the keyboard quick start requires a working bubblewrap sandbox")
        pytest.skip("no OS sandbox on this host")
    repo = tmp_path / "checkout"
    repo.mkdir()
    manifest = repo / "sarasec.yaml"
    manifest.write_text(
        """\
schema_version: 1
target: {id: keyboard-demo, repository: example-org/keyboard-demo, languages: [python]}
profiles: {standard: [quality.tests]}
plugin_checks:
  org.sarasec.quality/tests:
    mode: "off"
    settings: {reports: [junit.xml]}
""",
        encoding="utf-8",
    )
    report = repo / "junit.xml"
    junit = '<testsuite><testcase classname="demo" name="test_sum">{}</testcase></testsuite>'
    report.write_text(junit.format(""), encoding="utf-8")
    monkeypatch.chdir(repo)

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI test", "-c", "user.email=ci@example.test", *args],
            cwd=repo,
            encoding="utf-8",
        )

    def commit(message: str) -> str:
        git("add", ".")
        git("-c", "commit.gpgsign=false", "commit", "-qm", message)
        return git("rev-parse", "HEAD").strip()

    git("init", "-q")
    base_sha = commit("passing test artifact")
    runner = CliRunner()
    for args in (["plugins", "bundle", "add"], ["targets", "add", str(manifest)]):
        result = runner.invoke(cli_app, args)
        assert result.exit_code == 0, result.output
    baseline_manifest = tmp_path / "baseline.yaml"
    baseline_manifest.write_text(
        manifest.read_text(encoding="utf-8").replace('mode: "off"', "mode: audit"),
        encoding="utf-8",
    )
    base_result = runner.invoke(
        cli_app,
        [
            "run",
            "--manifest",
            str(baseline_manifest),
            "--repo",
            str(repo),
            "--head",
            base_sha,
            "--json",
        ],
    )
    assert base_result.exit_code == 0, base_result.output
    baseline = RunRecord.model_validate_json(base_result.stdout)
    assert not baseline.findings
    report.write_text(junit.format("<failure/>"), encoding="utf-8")
    head_sha = commit("failing test artifact")
    before = {path.name: path.read_bytes() for path in repo.iterdir() if path.is_file()}

    store = Store()
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 14)) as pilot:
        await pilot.press("down", "enter")
        async with asyncio.timeout(5):
            while app.selected_target is None:
                await pilot.pause(0.02)
        await pilot.press("m")
        async with asyncio.timeout(5):
            while not isinstance(app.screen, ModulesScreen) or not app.screen.is_mounted:
                await pilot.pause(0.02)
        await pilot.press("slash", *"quality.tests", "tab", "space")
        assert app.screen.draft.mode("quality.tests")[0] == "audit"
        await pilot.press("ctrl+s")
        async with asyncio.timeout(10):
            while app.screen.draft.diff():
                await pilot.pause(0.03)

        await pilot.press("escape", "p")
        assert isinstance(app.screen, PlanScreen)
        preview = app.screen.plan
        assert [(entry.key, entry.mode) for entry in preview.entries] == [
            ("quality.tests", "audit")
        ]
        assert [row[0] for row in store.list_runs()] == [baseline.run_id]
        await pilot.press("r")
        assert isinstance(app.screen, RunScreen)
        run = app.screen
        async with asyncio.timeout(10):
            while not run.ready or not run.query_one("#run-repo", Input).has_focus:
                await pilot.pause(0.03)
        choices = run.query_one("#run-baseline", Select)
        await pilot.press("down")
        async with asyncio.timeout(5):
            while not choices.has_focus:
                await pilot.pause(0.02)
        await pilot.press("enter")
        async with asyncio.timeout(5):
            while not choices.expanded:
                await pilot.pause(0.02)
        await pilot.press("down", "enter")
        async with asyncio.timeout(5):
            while (
                choices.value != baseline.run_id
                or run.query_one("#run-base", Input).value != base_sha
            ):
                await pilot.pause(0.02)
        await pilot.press("ctrl+enter")
        async with asyncio.timeout(30):
            while not run.finished:
                await pilot.pause(0.03)
        record = run.record
        assert record is not None, str(run.query_one("#run-status", Static).render())
        assert record.plan_digest == preview.digest
        assert record.head_sha == head_sha and record.base_sha == base_sha
        assert record.status.value == "passed", record
        assert record.verdict and record.verdict.baseline.state == "used"
        assert store.get_run(record.run_id) == record

        await pilot.press("f")
        assert isinstance(app.screen, ResultsScreen)
        results = app.screen
        findings = results.query_one("#findings-list", ListView)
        async with asyncio.timeout(10):
            while not results.findings or not findings.has_focus or findings.index != 0:
                await pilot.pause(0.03)
        await pilot.press("enter")
        assert isinstance(app.screen, FindingScreen)
        finding = app.screen.finding
        assert finding.rule_id == "test.failed"
        assert finding.path == "junit.xml" and finding.symbol == "demo::test_sum"
        assert finding.baseline_relation is BaselineRelation.NEW
        await pilot.press("e")
        assert isinstance(app.screen, ExportScreen)
        form = app.screen
        select = form.format_select
        async with asyncio.timeout(5):
            while not select.has_focus:
                await pilot.pause(0.02)
        await pilot.press("enter")
        async with asyncio.timeout(5):
            while not select.expanded:
                await pilot.pause(0.02)
        await pilot.press("down", "enter")
        target = tmp_path / DEFAULT_FILENAMES[ExportFormat.AGENT_JSON]
        field = form.query_one("#export-path", Input)
        async with asyncio.timeout(5):
            while select.value is not ExportFormat.AGENT_JSON or field.value != target.name:
                await pilot.pause(0.02)
        await pilot.press("tab", "home", *"../")
        assert field.value == f"../{target.name}"
        await pilot.press("tab", "enter")
        status = form.query_one("#export-status", Static)
        async with asyncio.timeout(10):
            while "Saved" not in str(status.render()):
                await pilot.pause(0.03)
        exported = target.read_text(encoding="utf-8")
        brief = json.loads(exported)
        assert brief["schema"] == "sarasec.agent-brief/1"
        assert brief["run"]["report_digest"] == record.report_digest
        assert brief["verdict"] == {"status": "passed", "exit_code": 0}
        assert not brief["fix"]  # The observed audit finding does not block policy.
        assert exported == export(record, ExportFormat.AGENT_JSON)
    assert {path.name: path.read_bytes() for path in repo.iterdir() if path.is_file()} == before


async def test_modules_recovers_an_incompatible_saved_revision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sarasec.core.module_config import ModuleConfiguration
    from sarasec.tui.modules import ModulesScreen, RevisionScreen

    monkeypatch.setattr("sarasec.core.module_config.in_ci_job", lambda: False)
    store, manifest = register_demo(tmp_path)
    record = store.get_target("demo-app")
    assert record is not None
    base = load_manifest(manifest)
    bad_revision = store.append_module_revision(record, base.digest, None, '{"target": {}}')
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.press("down", "enter", "r")
        assert "cannot be applied" in str(app.query_one("#selection", Static).render())
        await pilot.press("m")
        async with asyncio.timeout(5):
            while not isinstance(app.screen, ModulesScreen) or not app.screen.is_mounted:
                await pilot.pause(0.02)
        modules = app.screen
        assert "cannot be applied" in str(modules.query_one("#modules-help", Static).render())
        await pilot.press("r")
        async with asyncio.timeout(5):
            while not isinstance(app.screen, RevisionScreen) or not app.screen.is_mounted:
                await pilot.pause(0.02)
            restore = app.screen.query_one("#restore-revision", Button)
            while restore.disabled or not restore.is_on_screen:
                await pilot.pause(0.02)
            assert await pilot.click(restore)
            status = modules.query_one("#module-status", Static)
            while app.screen is not modules or "Saved local revision" not in str(status.render()):
                await pilot.pause(0.02)
    state = ModuleConfiguration(store, "demo-app").load(history=True)
    assert state.effective.digest == base.digest
    assert len(state.revisions) == 2 and state.revisions[1] == bad_revision


async def test_tui_rejects_production_scope_after_target_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, manifest = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))

    def no_plan(*args: object, **kwargs: object) -> None:
        raise AssertionError("invalid target scope reached the planner")

    async with app.run_test(size=(100, 30)) as pilot:
        home = app.screen
        targets = app.query_one("#targets", ListView)
        async with asyncio.timeout(10):
            while not targets.children or not targets.has_focus:
                await pilot.pause(0.02)
        await pilot.press("down", "enter")
        async with asyncio.timeout(10):
            while app.selected_target is None:
                await pilot.pause(0.02)
        assert not app.query_one("#run-target", Button).disabled

        data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        data["execution"]["network"] = "allowed"
        data["network_tests"] = {
            "allowed_environments": ["production"],
            "allowed_hosts": ["service.example.invalid"],
        }
        manifest.write_text(yaml.safe_dump(data), encoding="utf-8")
        monkeypatch.setattr("sarasec.tui.app.build_plan", no_plan)

        for key, action in (("p", "plan"), ("r", "run")):
            await pilot.press(key)
            assert app.screen is home
            status = render_text(home.query_one("#selection", Static).content)
            assert f"Cannot open {action}: manifest failed validation" in status
    assert not store.list_runs()


async def test_target_replacement_requires_the_tui_to_refresh(tmp_path: Path) -> None:
    store, manifest = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.press("down", "enter")
        replacement = manifest.with_name("replacement.yaml")
        replacement.write_bytes(manifest.read_bytes())
        store.register_target("demo-app", "example-org/demo-app", replacement, "base")
        await pilot.press("m")
        status = str(app.query_one("#selection", Static).render())
        assert "Target registration changed" in status and "F5" in status
        targets = app.query_one("#targets", ListView)
        original_row = targets.children[0]
        assert isinstance(original_row, ListItem)
        await pilot.press("f5")
        await app.workers.wait_for_complete()
        app.on_list_view_selected(ListView.Selected(targets, original_row, 0))
        assert app.selected_target is None
        await pilot.press("enter")
        assert app.selected_target is not None
        assert Path(app.selected_target.manifest_path) == replacement.resolve()


def test_save_preserves_a_local_override_from_a_removed_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sarasec.core.module_config import ModuleConfiguration
    from sarasec.tui.modules import ModuleDraft

    monkeypatch.setattr("sarasec.core.module_config.in_ci_job", lambda: False)
    store, manifest = register_demo(tmp_path)
    record = store.get_target("demo-app")
    assert record is not None
    store.append_module_revision(
        record,
        load_manifest(manifest).digest,
        None,
        '{"plugin_checks":{"example.plugin/check":{"mode":"audit","settings":{"limit":3}}}}',
    )
    config = ModuleConfiguration(store, "demo-app")
    state = config.load(history=True)
    draft = ModuleDraft(state.effective.manifest)
    draft.cycle("quality.ruff")
    draft.cycle("quality.ruff")
    updated, revision = config.save(state, draft.manifest())
    assert updated.manifest.plugin_checks["example.plugin/check"].settings == {"limit": 3}
    assert config.load().revisions == [revision]


def test_integration_sources_distinguish_defaults_and_explicit_values(demo_manifest: Path) -> None:
    from sarasec.tui.modules import ModuleDraft

    draft = ModuleDraft(load_manifest(demo_manifest).manifest)
    assert draft.mode("integrations.ci_artifact_ingest") == ("on", "manifest")
    assert draft.mode("integrations.github_feedback") == ("off", "default")
    draft.cycle("integrations.github_feedback")
    assert draft.mode("integrations.github_feedback") == ("on", "draft")
    draft.cycle("integrations.github_feedback")
    assert draft.mode("integrations.github_feedback") == ("off", "default")
    draft.cycle("integrations.ci_artifact_ingest")
    assert draft.mode("integrations.ci_artifact_ingest") == ("off", "draft")
    draft.reset()
    assert draft.mode("integrations.ci_artifact_ingest") == ("on", "manifest")


async def test_integration_network_metadata_is_visible(tmp_path: Path) -> None:
    from textual.widgets import DataTable

    from sarasec.tui.modules import ModulesScreen

    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.press("down", "enter", "m")
        assert isinstance(app.screen, ModulesScreen)
        screen = app.screen
        table = screen.query_one(DataTable)
        github = table.get_row_at(screen.visible_keys.index("integrations.github_feedback"))
        artifacts = table.get_row_at(screen.visible_keys.index("integrations.ci_artifact_ingest"))
        assert [str(cell) for cell in github[2:4]] == ["default", "yes"]
        assert [str(cell) for cell in artifacts[2:4]] == ["manifest", "unknown"]


async def test_modules_drops_attempt_read_during_table_teardown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from textual.widgets import DataTable

    from sarasec.tui.modules import ModulesScreen

    started, release = threading.Event(), threading.Event()

    def delayed_attempt(store: Store, target_id: str, repository: str) -> tuple[None, Text]:
        started.set()
        assert release.wait(10), "test did not release the stored attempt read"
        return None, Text("Finished reading attempts")

    monkeypatch.setattr("sarasec.tui.modules.read_latest_attempt", delayed_attempt)
    store, manifest = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 30)) as pilot:
        modules = ModulesScreen(load_manifest(manifest).manifest, store=store)
        await app.push_screen(modules)
        try:
            async with asyncio.timeout(5):
                while not started.is_set():
                    await pilot.pause(0.02)
            await modules.query_one(DataTable).remove()
            assert modules.is_attached
        finally:
            release.set()
        await app.workers.wait_for_complete()
        label = modules.query_one("#modules-recorded-run", Static)
        assert "Loading latest attempt" in render_text(label.content)


async def test_footer_uses_the_same_row_count_across_screens(tmp_path: Path) -> None:
    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    one_row, two_rows = app.footer_fit_widths
    async with app.run_test(size=(two_rows, 24)) as pilot:

        async def check_footer(rows: int, sections: list[str]) -> ShortcutFooter:
            footer = app.screen.query_one(ShortcutFooter)
            async with asyncio.timeout(5):
                while True:
                    headings = footer.query(".shortcut-section").results(Static)
                    labels = list(dict.fromkeys(str(heading.content) for heading in headings))
                    if footer.region.height == rows and labels == sections:
                        break
                    await pilot.pause(0.02)
            assert len(footer.query(".shortcut-row")) == rows
            return footer

        await pilot.press("down", "enter")
        targets = await check_footer(2, ["Navigation", "Actions", "More"])
        await pilot.press("m")
        await check_footer(2, ["Navigation", "Actions", "More"])

        await pilot.press("escape", "p")
        plan = await check_footer(2, ["Navigation", "Actions", "More"])
        assert plan is not targets
        await pilot.resize_terminal(one_row, 24)
        await check_footer(1, ["Navigation", "Actions", "More"])
        await pilot.press("escape")
        assert await check_footer(1, ["Navigation", "Actions", "More"]) is targets

        await pilot.resize_terminal(two_rows - 1, 24)
        await check_footer(3, ["Navigation", "Actions", "More"])
        await pilot.press("m")
        await check_footer(3, ["Navigation", "Actions", "More"])

        await pilot.resize_terminal(two_rows, 24)
        await check_footer(2, ["Navigation", "Actions", "More"])
        await pilot.resize_terminal(80, 12)
        footer = await check_footer(3, ["Navigation", "Actions", "More"])
        help_key = next(
            key for key in footer.query(ShortcutKey) if key.active.binding.action == "help"
        )
        assert footer.region.contains_region(help_key.region) and help_key.region.area
        assert await pilot.click(help_key)
        async with asyncio.timeout(5):
            while not isinstance(app.screen, HelpScreen):
                await pilot.pause(0.02)
        await pilot.press("escape", "question_mark")
        assert isinstance(app.screen, HelpScreen)


async def test_open_and_copy_diagnostics(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store(tmp_path / "state")
    app = WorkbenchApp(RegistryTargetSource(store))
    copied: list[str] = []
    monkeypatch.setattr(app, "copy_to_clipboard", copied.append)
    monkeypatch.setattr(diagnostics, "sandbox_available", lambda: False)
    async with app.run_test(size=(100, 28)) as pilot:
        home = app.screen
        await pilot.press("f2", "r", "h")
        screen = app.screen
        assert isinstance(screen, diagnostics.DiagnosticsScreen)
        assert not {"m", "p", "r", "h", "o"} & screen.active_bindings.keys()
        await app.workers.wait_for_complete()
        await pilot.resize_terminal(36, 12)
        assert screen.focused is screen.query_one(VerticalScroll)
        await pilot.press("c")
        assert len(copied) == 1
        assert "Python:" in copied[0] and "Textual:" in copied[0]
        assert "Plugin registry: Empty" in copied[0]
        assert str(tmp_path) not in copied[0]
        report = screen.query_one("#diagnostics-report", Static)
        await pilot.press("v")
        source = report.content
        assert isinstance(source, Text) and source.plain == copied[0]
        await pilot.press("v")
        assert isinstance(report.content, Table)
        await pilot.press("escape")
        assert app.screen_stack[-1] is home


async def test_diagnostics_keeps_runtime_visible_when_registry_cannot_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable(store: Store) -> None:
        raise RegistryError("private registry details")

    monkeypatch.setattr(diagnostics, "load_registry", unavailable)
    monkeypatch.setattr(diagnostics, "sandbox_available", lambda: False)
    app = WorkbenchApp(RegistryTargetSource(Store(tmp_path / "state")))
    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("f2")
        await app.workers.wait_for_complete()
        screen = app.screen
        assert isinstance(screen, diagnostics.DiagnosticsScreen)
        assert "SaraSec" in screen.summary and "Plugin registry: Unavailable" in screen.summary
        assert "private registry details" not in screen.summary
        assert screen.query_one("#diagnostics-report", Static).content


def test_diagnostics_distinguishes_package_registration_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry = PluginRegistry(
        InstalledPlugin(state.value, "1.0.0", "", "/private/path", "", None, state)
        for state in Availability
    )
    monkeypatch.setattr(diagnostics, "load_registry", lambda store: registry)
    monkeypatch.setattr(diagnostics, "sandbox_available", lambda: False)
    rows = diagnostics._inventory(Store(tmp_path / "state"))
    assert ("missing", "Package missing", "Version 1.0.0") in rows
    assert ("digest_mismatch", "Package changed", "Version 1.0.0") in rows
    assert ("incompatible", "Incompatible host API", "Version 1.0.0") in rows
    assert "/private/path" not in str(rows)


async def test_add_target_and_open_it_without_restarting(tmp_path: Path) -> None:
    path = tmp_path / "demo manifest.yaml"
    original = Path("examples/targets/demo/sarasec.yaml").read_bytes()
    path.write_bytes(original)
    store = Store(tmp_path / "state")
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 28)) as pilot:
        home = app.screen
        await pilot.press("a")
        screen = app.screen
        assert isinstance(screen, TargetRegistrationScreen)
        field = screen.query_one(Input)
        submit = screen.query_one(Button)
        assert field.has_focus
        await pilot.press("shift+tab")
        assert submit.has_focus
        await pilot.press("tab")
        assert field.has_focus
        field.value = str(path)
        await pilot.resize_terminal(80, 12)
        await pilot.press("down")
        assert submit.has_focus
        await pilot.press("up")
        assert field.has_focus
        await pilot.press("enter")
        assert submit.has_focus
        assert not store.list_targets()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        async with asyncio.timeout(5):
            while "Registered demo-app" not in str(home.query_one("#status", Static).content):
                await pilot.pause(0.02)
        assert app.screen_stack[-1] is home
        targets = home.query_one(ListView)
        async with asyncio.timeout(5):
            while not targets.has_focus or targets.index != 0:
                await pilot.pause(0.02)
        await pilot.press("enter")
        async with asyncio.timeout(5):
            while app.selected_target is None:
                await pilot.pause(0.02)
        assert app.selected_target.id == "demo-app"
    stored = store.get_target("demo-app")
    assert stored is not None and Path(stored.manifest_path) == path.resolve()
    assert path.read_bytes() == original


async def test_add_target_rejects_invalid_files_and_duplicate_ids(tmp_path: Path) -> None:
    invalid = tmp_path / "invalid.yaml"
    invalid.write_text("[]", encoding="utf-8")
    duplicate = Path("examples/targets/demo/sarasec.yaml").resolve()
    store = Store(tmp_path / "state")
    store.register_target("demo-app", "existing/repo", invalid, "original")
    original = store.get_target("demo-app")
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("a")
        screen = app.screen
        assert isinstance(screen, TargetRegistrationScreen)
        field = screen.query_one(Input)
        submit = screen.query_one(Button)
        status = screen.query_one("#registration-status", Static)
        errors = screen.query_one("#registration-errors", Static)
        field.value = str(invalid)
        await pilot.press("enter", "enter")
        await app.workers.wait_for_complete()
        assert "YAML mapping" in str(errors.content)
        assert "Registration failed" in str(status.content)
        assert screen.region.contains_region(status.region) and status.region.area
        async with asyncio.timeout(5):
            while not field.has_focus:
                await pilot.pause(0.02)
        assert screen.region.contains_region(field.region) and field.region.area
        field.value = str(duplicate)
        await pilot.press("enter")
        async with asyncio.timeout(5):
            while not submit.has_focus or submit.has_class("-active"):
                await pilot.pause(0.02)
        await pilot.press("enter")
        async with asyncio.timeout(5):
            while "already registered" not in str(errors.content):
                await pilot.pause(0.02)
        assert app.screen_stack[-1] is screen
        await pilot.press("escape")
    assert store.get_target("demo-app") == original


async def test_quit_waits_for_a_registration_in_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entered = threading.Event()
    release = threading.Event()
    original = target_registration._register

    def delayed(store: Store, value: str) -> str:
        entered.set()
        if not release.wait(10):
            raise AssertionError("test did not release registration")
        return original(store, value)

    monkeypatch.setattr(target_registration, "_register", delayed)
    store = Store(tmp_path / "state")
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("a")
        screen = app.screen
        assert isinstance(screen, TargetRegistrationScreen)
        screen.query_one(Input).value = str(Path("examples/targets/demo/sarasec.yaml").resolve())
        await pilot.press("enter", "enter")
        try:
            assert await asyncio.to_thread(entered.wait, 5)
            await pilot.press("escape", "question_mark", "ctrl+p")
            assert screen.is_active
            app.simulate_key("ctrl+q")
            async with asyncio.timeout(5):
                while not screen.quit_requested:
                    await asyncio.sleep(0.01)
            assert app.is_running and not store.list_targets()
        finally:
            release.set()
        async with asyncio.timeout(5):
            while app.is_running:
                await asyncio.sleep(0.01)
    assert store.get_target("demo-app") is not None


async def test_target_registration_survives_a_failed_list_refresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = Store(tmp_path / "state")
    source = RegistryTargetSource(store)
    app = WorkbenchApp(source)
    read_targets = source.list_targets
    broken = False

    def list_targets() -> list[Target]:
        if broken:
            raise OSError("temporary registry problem")
        return read_targets()

    monkeypatch.setattr(source, "list_targets", list_targets)
    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("a")
        screen = app.screen
        assert isinstance(screen, TargetRegistrationScreen)
        field = screen.query_one(Input)
        field.value = str(Path("examples/targets/demo/sarasec.yaml").resolve())
        button = screen.query_one("#register-target", Button)
        async with asyncio.timeout(5):
            while not field.has_focus:
                await pilot.pause(0.02)
        broken = True
        await pilot.press("enter")
        async with asyncio.timeout(5):
            while not button.has_focus:
                await pilot.pause(0.02)
        await pilot.press("enter")
        status = app.query_one("#status", Static)
        async with asyncio.timeout(5):
            while "Press F5 to retry" not in str(status.content):
                await pilot.pause(0.02)
        assert "Registered demo-app" in str(status.content)
        assert store.get_target("demo-app") is not None
        broken = False
        await pilot.press("f5")
        async with asyncio.timeout(5):
            while "Press Enter to select" not in str(status.content):
                await pilot.pause(0.02)
        await pilot.press("enter")
        assert app.selected_target is not None and app.selected_target.id == "demo-app"


async def test_profile_membership_is_drafted_and_saved_locally(tmp_path: Path) -> None:
    from textual.widgets import SelectionList

    from sarasec.core.module_config import ModuleConfiguration
    from sarasec.plugins.package import package_digest
    from sarasec.plugins.registry import register_package
    from sarasec.tui.modules import ModulesScreen, ProfileChecksScreen

    store, path = register_demo(tmp_path)
    original = path.read_bytes()
    package = Path("src/sarasec/bundle/quality").resolve()
    register_package(store, package, package_digest(package))
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("down", "enter")
        async with asyncio.timeout(5):
            while app.selected_target is None:
                await pilot.pause(0.02)
        app.query_one("#profile", Select).value = "pre-commit"
        await pilot.press("m")
        assert isinstance(app.screen, ModulesScreen)
        modules = app.screen
        await pilot.press("b")
        async with asyncio.timeout(5):
            while not isinstance(app.screen, ProfileChecksScreen) or not app.screen.query(
                "#profile-check-list"
            ):
                await pilot.pause(0.02)
        editor = app.screen
        assert isinstance(editor, ProfileChecksScreen)
        assert editor.profile == "pre-commit"
        checks = editor.query_one(SelectionList)
        async with asyncio.timeout(5):
            while not checks.has_focus:
                await pilot.pause(0.02)
        assert set(checks.selected) == {"quality.ruff", "security.secrets"}
        direct = "org.sarasec.quality/mypy"
        checks.highlighted = editor.keys.index(direct)
        await pilot.press("space")
        async with asyncio.timeout(5):
            while direct not in checks.selected:
                await pilot.pause(0.02)
        checks.highlighted = editor.keys.index("security.secrets")
        await pilot.press("space")
        async with asyncio.timeout(5):
            while "security.secrets" in checks.selected:
                await pilot.pause(0.02)
        assert set(checks.selected) == {"quality.ruff", direct}
        await pilot.press("ctrl+enter")
        async with asyncio.timeout(5):
            while direct not in modules.draft.manifest().effective_profiles()["pre-commit"]:
                await pilot.pause(0.02)
        config = ModuleConfiguration(store, "demo-app")
        assert config.load().effective.manifest.effective_profiles()["pre-commit"] == (
            "quality.ruff",
            "security.secrets",
        )
        assert "profiles" in modules.draft.diff()
        await pilot.press("ctrl+s")
        async with asyncio.timeout(5):
            while config.load().effective.manifest.effective_profiles()["pre-commit"] != (
                "quality.ruff",
                direct,
            ):
                await pilot.pause(0.02)
    assert path.read_bytes() == original


def test_readding_original_members_clears_the_profile_diff() -> None:
    from sarasec.tui.modules import ModuleDraft

    manifest = load_manifest(Path("examples/targets/demo/sarasec.yaml")).manifest
    draft = ModuleDraft(manifest)
    draft.set_profile_members("pre-commit", ("security.secrets",))
    draft.set_profile_members("pre-commit", ("security.secrets", "quality.ruff"))
    assert not draft.diff()


@pytest.mark.parametrize("network", ["allowed", "denied"])
@pytest.mark.parametrize("removal", [True, False])
def test_local_profiles_do_not_change_network_membership(
    tmp_path: Path, network: str, removal: bool
) -> None:
    from sarasec.config.loader import ConfigError
    from sarasec.config.schema import Manifest
    from sarasec.core.module_config import ModuleConfiguration
    from sarasec.plugins.registry import PluginRegistry

    store, path = register_demo(tmp_path)
    payload = load_manifest(path).manifest.model_dump(mode="json")
    payload["execution"]["network"] = network
    payload["network_tests"]["allowed_environments"] = ["staging"]
    members = payload["profiles"]["pre-commit"]
    if removal:
        members.append("security.dast")
    path.write_text(json.dumps(payload), encoding="utf-8")
    config = ModuleConfiguration(store, "demo-app", PluginRegistry())
    state = config.load()
    if removal:
        members.remove("security.dast")
    else:
        members.append("security.dast")
    draft = Manifest.model_validate(payload)
    with pytest.raises(ConfigError, match="network check membership"):
        config.save(state, draft)
    assert not config.load(history=True).revisions


def test_profile_added_gate_requires_owner_and_remains_local(tmp_path: Path) -> None:
    from sarasec.config.loader import ConfigError
    from sarasec.config.schema import Manifest
    from sarasec.core.module_config import ModuleConfiguration
    from sarasec.core.planner import Context
    from sarasec.plugins.registry import PluginRegistry

    store, path = register_demo(tmp_path)
    config = ModuleConfiguration(store, "demo-app", PluginRegistry())
    state = config.load()
    payload = state.effective.manifest.model_dump(mode="json")
    payload["profiles"]["pre-commit"].append("security.sast")
    draft = Manifest.model_validate(payload)
    changes = config.gate_changes(state, draft)
    assert [(change.key, change.profiles) for change in changes] == [
        ("security.sast", ("pre-commit",))
    ]
    with pytest.raises(ConfigError, match="policy owner"):
        config.save(state, draft)
    config.save(state, draft, policy_owner="Synthetic Owner")
    assert "security.sast" in config.load().effective.manifest.effective_profiles()["pre-commit"]
    ci = ModuleConfiguration(store, "demo-app", PluginRegistry(), context=Context.PULL_REQUEST)
    assert ci.load().effective == load_manifest(path)


async def test_settings_inspects_effective_config_and_reaches_existing_editors(
    tmp_path: Path,
) -> None:
    from sarasec.tui.modules import ModulesScreen
    from sarasec.tui.plan import PlanScreen
    from sarasec.tui.settings import TargetSettingsScreen

    store, path = register_demo(tmp_path)
    original = path.read_bytes()
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(36, 12)) as pilot:
        await pilot.press("down", "enter")
        target_footer = app.screen.query_one(ShortcutFooter)
        async with asyncio.timeout(5):
            while True:
                keys = target_footer.query(ShortcutKey)
                navigation = {
                    key.active.binding.action: key
                    for key in keys
                    if key.active.binding.action in {"overview", "settings"}
                }
                if len(navigation) == 2 and all(key.region.area for key in navigation.values()):
                    break
                await pilot.pause(0.02)
        for key in navigation.values():
            assert target_footer.region.contains_region(key.region)
        await pilot.press("s")
        async with asyncio.timeout(5):
            while True:
                settings = app.screen
                if isinstance(settings, TargetSettingsScreen):
                    report = settings.query_one("#target-settings-report", Static)
                    if isinstance(report.content, Group):
                        break
                await pilot.pause(0.02)
        report = settings.query_one("#target-settings-report", Static)
        text = render_text(report.content)
        assert "TARGET SETTINGS" in text and "demo-app" in text
        assert "Repository manifest" in text and "Local store" in text
        assert "NETWORK CONFIGURATION" in text and "denied" in text
        assert "CI artifact ingestion" in text and "PostHog signals" in text
        await pilot.resize_terminal(80, 12)
        await pilot.resize_terminal(36, 12)
        await pilot.press("end")
        viewport = settings.query_one(VerticalScroll)
        footer = settings.query_one(ShortcutFooter)
        async with asyncio.timeout(5):
            while viewport.scroll_y <= 0 or footer.region.width != 36:
                await pilot.pause(0.02)
            while True:
                shortcuts = list(footer.query(ShortcutKey))
                if len(shortcuts) >= 6 and all(key.region.area for key in shortcuts):
                    break
                await pilot.pause(0.02)
        for key in shortcuts:
            assert footer.region.contains_region(key.region)
        await pilot.press("m")
        assert isinstance(app.screen, ModulesScreen)
        await pilot.press("escape")
        async with asyncio.timeout(5):
            while not settings.is_active:
                await pilot.pause(0.02)
        assert settings.focused is viewport
        await app.workers.wait_for_complete()
        await pilot.press("p")
        assert isinstance(app.screen_stack[-1], PlanScreen)
        await pilot.press("escape")
        assert settings.is_active
    assert path.read_bytes() == original
    assert not store.list_runs(target_id="demo-app")


async def test_named_profile_and_default_are_saved_locally(tmp_path: Path) -> None:
    from textual.widgets import OptionList, SelectionList

    from sarasec.core.module_config import ModuleConfiguration
    from sarasec.core.planner import Context
    from sarasec.tui.modules import ModulesScreen, ProfileChecksScreen, ProfileDefinitionScreen
    from sarasec.tui.plan import PlanContextScreen, PlanScreen

    store, path = register_demo(tmp_path)
    original = path.read_bytes()
    app = WorkbenchApp(RegistryTargetSource(store))

    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("down", "enter")
        async with asyncio.timeout(5):
            while app.selected_target is None:
                await pilot.pause(0.02)
        await pilot.press("m")
        async with asyncio.timeout(5):
            while not isinstance(app.screen, ModulesScreen) or not app.screen.is_mounted:
                await pilot.pause(0.02)
        await pilot.press("u")
        definition = app.screen
        assert isinstance(definition, ProfileDefinitionScreen)
        options = definition.query_one(Select)
        async with asyncio.timeout(5):
            while not options.has_focus:
                await pilot.pause(0.02)
        await pilot.press("down")
        field = definition.query_one("#new-profile", Input)
        assert field.has_focus and not options.expanded
        await pilot.press("r", "e", "v", "i", "e", "w", "enter")
        apply = definition.query_one("#apply-profile-definition", Button)
        async with asyncio.timeout(5):
            while not apply.has_focus:
                await pilot.pause(0.02)
        await pilot.press("enter")

        async with asyncio.timeout(5):
            while not isinstance(app.screen_stack[-1], ModulesScreen):
                await pilot.pause(0.02)
        modules = app.screen_stack[-1]
        assert isinstance(modules, ModulesScreen)
        assert "review" in modules.draft.manifest().effective_profiles()
        help_text = modules.query_one("#modules-help", Static)
        assert "Schema 1" in str(help_text.content)
        config = ModuleConfiguration(store, "demo-app")
        assert "review" not in config.load().effective.manifest.profiles
        await pilot.press("b")
        checks = app.screen
        assert isinstance(checks, ProfileChecksScreen)
        check_list = checks.query_one(SelectionList)
        async with asyncio.timeout(5):
            while not check_list.has_focus:
                await pilot.pause(0.02)
        check_list.highlighted = checks.keys.index("quality.ruff")
        await pilot.press("space")
        async with asyncio.timeout(5):
            while "quality.ruff" not in check_list.selected:
                await pilot.pause(0.02)
        await pilot.press("ctrl+enter")
        async with asyncio.timeout(5):
            while modules.draft.manifest().profiles["review"] != ("quality.ruff",):
                await pilot.pause(0.02)
        await pilot.press("u")
        default_form = app.screen_stack[-1]
        assert isinstance(default_form, ProfileDefinitionScreen)
        default_select = default_form.query_one(Select)
        async with asyncio.timeout(5):
            while not default_select.has_focus:
                await pilot.pause(0.02)
        await pilot.press("enter")
        async with asyncio.timeout(5):
            while not default_select.expanded:
                await pilot.pause(0.02)
        await pilot.press("up", "enter")
        assert default_select.value == "review"
        await pilot.press("down", "down")
        apply_default = default_form.query_one("#apply-profile-definition", Button)
        async with asyncio.timeout(5):
            while not apply_default.has_focus:
                await pilot.pause(0.02)
        await pilot.press("enter")
        async with asyncio.timeout(5):
            while not modules.is_active:
                await pilot.pause(0.02)
        assert modules.draft.manifest().execution.default_profile == "review"
        assert "default_profile" in modules.draft.diff()
        await pilot.press("ctrl+s")
        assert "Saved local revision" in str(modules.query_one("#module-status", Static).content)
        await pilot.press("escape")
        assert app.query_one("#profile", Select).value == "review"
        assert app.selected_target is not None
        assert app.selected_target.default_profile == "review"
        await pilot.press("p", "c")
        async with asyncio.timeout(5):
            while not (
                isinstance(app.screen_stack[-1], PlanContextScreen)
                and isinstance(app.focused, OptionList)
            ):
                await pilot.pause(0.02)
        await pilot.press("down", "enter")
        async with asyncio.timeout(5):
            while not isinstance(app.screen_stack[-1], PlanScreen):
                await pilot.pause(0.02)
        local_plan = app.screen_stack[-1]
        assert isinstance(local_plan, PlanScreen)
        status = local_plan.query_one("#plan-context-status", Static)
        async with asyncio.timeout(5):
            while "Cannot preview pull_request" not in str(status.content):
                await pilot.pause(0.02)
        detail = local_plan.query_one("#plan-context-error", Static)
        assert "Choose a repository profile on Targets" in str(detail.content)
        assert local_plan.plan.profile == "review" and local_plan.plan.context is Context.LOCAL

    local = ModuleConfiguration(store, "demo-app").load().effective.manifest
    assert local.execution.default_profile == "review"
    assert local.profiles["review"] == ("quality.ruff",)
    assert RegistryTargetSource(store).list_targets()[0].default_profile == "review"
    ci = ModuleConfiguration(store, "demo-app", context=Context.PULL_REQUEST).load()
    assert ci.effective == load_manifest(path)
    env = {"SARASEC_HOME": str(store.home)}
    for args, expected in (
        (["--target", "demo-app"], "review"),
        (["--manifest", str(path)], "standard"),
        (["--target", "demo-app", "--context", "pull_request"], "standard"),
    ):
        result = CliRunner().invoke(cli_app, ["plan", "--json", *args], env=env)
        assert result.exit_code == 0, result.output
        assert json.loads(result.output)["profile"] == expected
    assert path.read_bytes() == original
    assert not store.list_runs(target_id="demo-app")


def test_profile_overlay_refuses_network_membership_and_other_execution_fields(
    tmp_path: Path,
) -> None:
    from sarasec.config.loader import ConfigError
    from sarasec.config.schema import Manifest
    from sarasec.core.module_config import ModuleConfiguration

    store, _ = register_demo(tmp_path)
    config = ModuleConfiguration(store, "demo-app")
    state = config.load()
    changes = state.effective.manifest.model_dump(mode="json")
    changes["profiles"]["network-checks"] = ["security.dast"]
    with pytest.raises(ConfigError, match="configure network check membership"):
        config.save(state, Manifest.model_validate(changes))
    changes["profiles"].pop("network-checks")
    changes["execution"]["max_parallel_checks"] = 1
    with pytest.raises(ConfigError, match="only set the default profile"):
        config.save(state, Manifest.model_validate(changes))
    record = store.get_target("demo-app")
    assert record is not None
    store.append_module_revision(
        record,
        state.base.digest,
        None,
        '{"execution":{"default_profile":"fast","network":"denied"}}',
    )
    with pytest.raises(ConfigError, match="cannot be applied"):
        config.load()


async def test_discarding_new_profile_restores_explicit_target_profile(tmp_path: Path) -> None:
    from sarasec.tui.modules import ModulesScreen, ProfileChecksScreen, ProfileDefinitionScreen

    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("down", "enter")
        app.query_one("#profile", Select).value = "pre-commit"
        await pilot.press("m", "u")
        form = app.screen
        assert isinstance(form, ProfileDefinitionScreen)
        form.query_one("#new-profile", Input).value = "temporary"
        apply = form.query_one("#apply-profile-definition", Button)
        apply.focus()
        await pilot.press("enter")
        async with asyncio.timeout(5):
            while not isinstance(app.screen_stack[-1], ModulesScreen):
                await pilot.pause(0.02)
        modules = app.screen_stack[-1]
        assert isinstance(modules, ModulesScreen)
        await pilot.press("r", "y")
        async with asyncio.timeout(5):
            while not modules.is_active or modules.draft.diff():
                await pilot.pause(0.02)
        await pilot.press("b")
        checks = app.screen_stack[-1]
        assert isinstance(checks, ProfileChecksScreen)
        assert checks.profile == "pre-commit"


async def test_settings_keeps_profile_selection_when_another_session_changes_default(
    tmp_path: Path,
) -> None:
    from sarasec.core.module_config import ModuleConfiguration
    from sarasec.tui.plan import PlanScreen
    from sarasec.tui.settings import TargetSettingsScreen

    store, _ = register_demo(tmp_path)
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 28)) as pilot:
        await pilot.press("down", "enter")
        assert app.query_one("#profile", Select).value == "standard"
        config = ModuleConfiguration(store, "demo-app")
        state = config.load()
        manifest = state.effective.manifest
        execution = manifest.execution.model_copy(update={"default_profile": "fast"})
        config.save(state, manifest.model_copy(update={"execution": execution}))
        await pilot.press("s")
        settings = app.screen
        assert isinstance(settings, TargetSettingsScreen)
        report = settings.query_one("#target-settings-report", Static)
        async with asyncio.timeout(5):
            while not isinstance(report.content, Group):
                await pilot.pause(0.02)
        rows = [line.split() for line in render_text(report.content).splitlines()]
        assert any("standard" in row and "selected" in row and "default" not in row for row in rows)
        assert any("fast" in row and "default" in row and "selected" not in row for row in rows)
        await pilot.press("p")
        plan = app.screen_stack[-1]
        assert isinstance(plan, PlanScreen)
        assert plan.plan.profile == "standard"


async def test_target_actions_wait_for_an_inflight_refresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, _ = register_demo(tmp_path)
    source = RegistryTargetSource(store)
    app = WorkbenchApp(source)
    read = source.list_targets
    started, release = threading.Event(), threading.Event()

    def paused_read() -> list[Target]:
        snapshot = read()
        started.set()
        assert release.wait(timeout=10)
        return snapshot

    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("down", "enter")
        assert app.selected_target is not None
        home = app.screen
        monkeypatch.setattr(source, "list_targets", paused_read)
        try:
            await pilot.press("f5")
            async with asyncio.timeout(5):
                while not started.is_set():
                    await pilot.pause(0.02)
            await pilot.press("m", "p", "s", "r")
            assert home.is_active
        finally:
            release.set()
        await app.workers.wait_for_complete()
        assert app.selected_target is not None
        assert app.query_one("#profile", Select).value == "standard"
