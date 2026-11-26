"""History comparison reads the two selected reports and keeps them intact."""

from io import StringIO
from pathlib import Path

import pytest
from policy_support import finding, module, record
from rich.console import Console
from rich.table import Table
from test_tui_findings import app_with_target, until
from textual.widgets import ListView, Static

from sarasec.core.store import Store
from sarasec.findings.models import BaselineRelation, PluginProvenance, RunRecord, Severity
from sarasec.tui.findings import (
    ComparisonChangesScreen,
    ComparisonScreen,
    FindingCountsScreen,
    HistoryScreen,
    ResultsScreen,
)


async def test_compare_runs_from_history_across_pages(tmp_path: Path) -> None:
    app, store = app_with_target(tmp_path)
    earlier = finding("old", severity=Severity.HIGH, relation=BaselineRelation.EXISTING)
    provenance = PluginProvenance(
        plugin_id="demo",
        plugin_version="1",
        package_digest="same-package",
        check_id="lint",
        config_digest="old-config",
        host_api="1.1",
    )
    reference = record(
        module(findings=(earlier,), version="1", provenance=provenance), target="demo-app"
    ).model_copy(
        update={
            "run_id": "reference",
            "started_at": "2026-01-01T00:00:00+00:00",
            "scanner_versions": {"ruff": "ruff-old", "removed": "old-tool"},
        }
    )
    selected = record(
        module(
            findings=(finding("new"),),
            version="2",
            analyzed=7,
            provenance=provenance.model_copy(update={"config_digest": "new-config"}),
        ),
        target="demo-app",
    ).model_copy(
        update={
            "run_id": "selected",
            "started_at": "2026-01-03T00:00:00+00:00",
            "scanner_versions": {"ruff": "ruff-new", "added": "new-tool"},
        }
    )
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
        assert "scanner versions" in str(screen.query_one("#compare-differences", Static).render())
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
        await pilot.press("d")
        changes = app.screen
        assert isinstance(changes, ComparisonChangesScreen)
        details = str(changes.query_one("#compare-change-details", Static).render())
        assert "SCANNER VERSIONS" in details and "CHECK PROVENANCE" in details
        assert "Reference: ruff-old" in details and "Selected:  ruff-new" in details
        assert "Engine version" in details
        assert "Reference: old-config" in details and "Selected:  new-config" in details
        assert "Reference: not recorded" in details and "Selected:  not recorded" in details
        assert "same-package" not in details
        await pilot.press("escape", "f")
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
        await pilot.press("escape")
        await pilot.resize_terminal(100, 28)
        await until(pilot, lambda: not compact_columns(), "wide comparison columns")
        await pilot.press("r")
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


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        ("missing", "no completed report"),
        ("target", "Run target does not match selection"),
        ("repository", "different repositories"),
    ],
)
async def test_comparison_refuses_stale_or_mismatched_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str, message: str
) -> None:
    app, store = app_with_target(tmp_path)
    reference = record(module(), target="demo-app").model_copy(update={"run_id": "reference"})
    selected = reference.model_copy(
        update={"run_id": "selected", "started_at": "2026-02-01T00:00:00+00:00"}
    )
    store.save_run(reference)
    store.save_run(selected)
    read = store.get_run

    def read_run(_: Store, run_id: str) -> RunRecord | None:
        if run_id != reference.run_id:
            return read(run_id)
        if failure == "missing":
            return None
        field = "target_id" if failure == "target" else "repository"
        return reference.model_copy(update={field: "different"})

    async with app.run_test(size=(80, 12)) as pilot:
        history = HistoryScreen(store, "demo-app")
        await app.push_screen(history)
        listing = history.query_one("#history-list", ListView)
        await until(pilot, lambda: listing.index == 0, "history selection")
        await pilot.press("down", "b", "up")
        assert history.reference_id == reference.run_id
        monkeypatch.setattr(Store, "get_run", read_run)
        await pilot.press("c")
        assert app.screen_stack[-1] is history
        assert message in str(history.query_one("#history-status", Static).render())


def test_intentional_ci_probe_failure() -> None:
    raise AssertionError("Intentional failure to verify the targeted CI gate")
