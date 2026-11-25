"""History comparison reads the two selected reports and keeps them intact."""

from io import StringIO
from pathlib import Path

from policy_support import finding, module, record
from rich.console import Console
from rich.table import Table
from test_tui_findings import app_with_target, until
from textual.widgets import ListView, Static

from sarasec.findings.models import BaselineRelation, Severity
from sarasec.tui.findings import ComparisonScreen, FindingCountsScreen, HistoryScreen, ResultsScreen


async def test_compare_runs_from_history_across_pages(tmp_path: Path) -> None:
    app, store = app_with_target(tmp_path)
    earlier = finding("old", severity=Severity.HIGH, relation=BaselineRelation.EXISTING)
    reference = record(module(findings=(earlier,), version="1"), target="demo-app").model_copy(
        update={"run_id": "reference", "started_at": "2026-01-01T00:00:00+00:00"}
    )
    selected = record(
        module(findings=(finding("new"),), version="2", analyzed=7), target="demo-app"
    ).model_copy(update={"run_id": "selected", "started_at": "2026-01-03T00:00:00+00:00"})
    store.save_run(reference)
    store.save_run(selected)
    for index in range(19):
        store.save_run(
            reference.model_copy(
                update={"run_id": f"run-{index:02d}", "started_at": "2026-01-02T00:00:00+00:00"}
            )
        )
    async with app.run_test(size=(80, 12)) as pilot:
        history = HistoryScreen(store, "demo-app")
        await app.push_screen(history)
        await until(pilot, lambda: len(history.run_ids) == 20, "first history page")
        await pilot.press("right_square_bracket")
        await until(pilot, lambda: history.run_ids == ["reference"], "reference page")
        listing = history.query_one("#history-list", ListView)
        await until(pilot, lambda: listing.index == 0, "reference selection")
        await pilot.press("b")
        assert history.reference_id == reference.run_id
        await pilot.press("c")
        assert "different run" in str(history.query_one("#history-status", Static).render())
        await pilot.press("left_square_bracket")
        await until(pilot, lambda: history.run_ids[:1] == ["selected"], "selected page")
        await until(pilot, lambda: listing.index == 0, "selected run cursor")
        await pilot.press("c")
        screen = app.screen
        assert isinstance(screen, ComparisonScreen)
        assert screen.reference == reference and screen.selected == selected
        output = StringIO()
        Console(file=output, width=120, color_system=None).print(screen._module_table())
        table = output.getvalue()
        assert "Scanner/config changed" in table
        assert "Analyzed: 5 files" in table and "Analyzed: 7 files" in table
        await pilot.resize_terminal(36, 12)
        modules = screen.query_one("#compare-modules", Static)

        def compact_columns() -> bool:
            rendered = modules.content
            return isinstance(rendered, Table) and len(rendered.columns) == 2

        await until(pilot, compact_columns, "stacked comparison columns")
        compact_output = StringIO()
        Console(file=compact_output, width=36, color_system=None).print(modules.content)
        assert "Ref." in compact_output.getvalue()
        assert "Selected" in compact_output.getvalue()
        await pilot.press("f")
        counts = app.screen
        assert isinstance(counts, FindingCountsScreen)
        counts_table = counts.query_one("#compare-finding-counts", Static)
        await until(pilot, lambda: 0 < counts_table.region.width <= 36, "compact findings table")
        count_output = StringIO()
        Console(file=count_output, width=36, color_system=None).print(counts_table.content)
        assert "Ref." in count_output.getvalue() and "Sel." in count_output.getvalue()
        rows = {
            fields[0]: fields[1:]
            for line in count_output.getvalue().splitlines()
            if (fields := line.split())
        }
        assert rows["Total"] == ["1", "1"]
        assert rows["high"] == ["1", "0"]
        assert rows["existing"] == ["1", "0"]
        assert rows["medium"] == ["0", "1"]
        assert rows["unclassified"] == ["0", "1"]
        await pilot.press("escape", "r")
        reference_results = app.screen
        assert isinstance(reference_results, ResultsScreen)
        assert reference_results.record == reference
        await pilot.press("escape", "enter")
        results = app.screen
        assert isinstance(results, ResultsScreen)
        assert results.record == selected
        await pilot.press("escape", "escape")
        assert app.screen_stack[-1] is history
        assert history.reference_id == reference.run_id
    assert store.get_run(reference.run_id) == reference
    assert store.get_run(selected.run_id) == selected
