"""Interaction checks for the backend-independent terminal shell."""

from textual.widgets import Select, Static

from sarasec.tui.app import HelpScreen, WorkbenchApp
from sarasec.tui.models import Target


class FixtureTargets:
    def list_targets(self) -> list[Target]:
        return [Target("sample", "Sample", "/synthetic/sample")]


class EmptyTargets:
    def list_targets(self) -> list[Target]:
        return []


async def test_missing_registry_is_visible() -> None:
    app = WorkbenchApp()
    async with app.run_test(size=(80, 24)):
        assert "not connected" in str(app.query_one("#status", Static).render())


async def test_empty_registry_is_distinct() -> None:
    app = WorkbenchApp(EmptyTargets())
    async with app.run_test(size=(80, 24)):
        assert "No targets configured" in str(app.query_one("#status", Static).render())


async def test_keyboard_target_profile_and_help() -> None:
    app = WorkbenchApp(FixtureTargets())
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter")
        assert app.selected_target == Target("sample", "Sample", "/synthetic/sample")
        select = app.query_one("#profile", Select)
        select.value = "deep"
        assert select.value == "deep"
        await pilot.press("question_mark")
        assert isinstance(app.screen, HelpScreen)
        await pilot.press("escape")
        assert not isinstance(app.screen, HelpScreen)
        await pilot.press("q")
        assert not app.is_running
