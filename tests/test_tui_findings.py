"""Exercise stored results and finding navigation using synthetic data."""

from pathlib import Path

from policy_support import finding, module, record
from textual.containers import VerticalScroll
from textual.widgets import ListView, Static

from sarasec.config.loader import load_manifest
from sarasec.core.store import Store
from sarasec.findings.models import BaselineRelation, ModuleStatus, RunStatus, Severity
from sarasec.tui.app import WorkbenchApp
from sarasec.tui.findings import FindingScreen, HistoryScreen, ResultsScreen
from sarasec.tui.models import RegistryTargetSource


def app_with_target(tmp_path: Path) -> tuple[WorkbenchApp, Store]:
    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    return WorkbenchApp(RegistryTargetSource(store)), store


async def test_history_scopes_runs_and_opens_finding_in_narrow_terminal(tmp_path: Path) -> None:
    app, store = app_with_target(tmp_path)
    item = finding(
        path="src/example.py",
        rule="SYN001",
        severity=Severity.HIGH,
        relation=BaselineRelation.UNCLASSIFIED,
        message="synthetic finding",
    ).model_copy(update={"evidence_excerpt": "example evidence", "remediation_guidance": "fix it"})
    run = record(
        module(findings=(item,)),
        module(key="security.sast", status=ModuleStatus.INCOMPLETE, reason="scanner unavailable"),
        status=RunStatus.INCOMPLETE,
        target="demo-app",
    )
    store.save_run(run)
    store.save_run(record(target="another-target").model_copy(update={"run_id": "other"}))
    async with app.run_test(size=(80, 10)) as pilot:
        await pilot.press("down", "enter", "h")
        assert isinstance(app.screen, HistoryScreen)
        assert app.screen.run_ids == [run.run_id]
        await pilot.press("enter")
        assert isinstance(app.screen, ResultsScreen)
        summary = str(app.screen.query_one("#results-summary", Static).render())
        assert "incomplete" in summary and "Policy: not evaluated" in summary
        module_text = str(app.screen.query_one("#results-modules", Static).render())
        assert "scanner unavailable" in module_text and "analyzed 5 files" in module_text
        listing = app.screen.query_one("#findings-list", ListView)
        await pilot.press("tab")
        assert app.focused is listing
        await pilot.press("enter")
        assert isinstance(app.screen, FindingScreen)
        detail = str(app.screen.query_one("#finding-detail", Static).render())
        assert "SYN001" in detail and "src/example.py:3" in detail
        assert "example evidence" in detail and "fix it" in detail
        scroll = app.screen.query_one("#finding-content", VerticalScroll)
        await pilot.press("end")
        for _ in range(30):
            if scroll.scroll_y == scroll.max_scroll_y:
                break
            await pilot.pause(0.1)
        assert scroll.max_scroll_y > 0 and scroll.scroll_y == scroll.max_scroll_y
        await pilot.press("escape", "escape", "escape")
        assert not isinstance(app.screen, HistoryScreen)


async def test_empty_and_interrupted_runs_are_not_reported_as_clean(tmp_path: Path) -> None:
    app, store = app_with_target(tmp_path)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter", "h")
        assert "No stored runs" in str(app.screen.query_one("#history-status", Static).render())
        await pilot.press("escape")
        store.begin_run("pending", "demo-app", "2026-01-01")
        await pilot.press("h", "enter")
        assert isinstance(app.screen, HistoryScreen)
        assert "no completed report" in str(
            app.screen.query_one("#history-status", Static).render()
        )


async def test_untrusted_stored_text_is_safe_and_no_findings_is_not_a_pass(tmp_path: Path) -> None:
    app, store = app_with_target(tmp_path)
    result = record(
        module(key="unsafe\x1b[2J", status=ModuleStatus.ERROR, reason="bad\nreason", analyzed=0),
        status=RunStatus.INCOMPLETE,
        target="demo-app",
    )
    store.save_run(result)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter", "h", "enter")
        assert isinstance(app.screen, ResultsScreen)
        text = str(app.screen.query_one("#results-modules", Static).render())
        assert "\x1b" not in text and "unsafe" in text and "bad�reason" in text
        assert "coverage not reported" in text
        assert "Check module statuses" in str(
            app.screen.query_one("#findings-heading", Static).render()
        )
        assert not app.screen.query_one("#findings-list", ListView).display


async def test_stored_policy_verdict_is_shown_separately(tmp_path: Path) -> None:
    from sarasec.findings.models import BaselineSummary, Verdict

    app, store = app_with_target(tmp_path)
    verdict = Verdict(
        status=RunStatus.POLICY_FAILED,
        exit_code=1,
        policy_digest="policy",
        evaluated_on="2026-01-01",
        baseline=BaselineSummary(state="used"),
        verdict_digest="verdict",
    )
    result = record(module(), status=RunStatus.POLICY_FAILED, target="demo-app").model_copy(
        update={"verdict": verdict}
    )
    store.save_run(result)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter", "h", "enter")
        assert isinstance(app.screen, ResultsScreen)
        summary = str(app.screen.query_one("#results-summary", Static).render())
        assert "Policy: policy_failed (exit 1)" in summary
        assert "not evaluated" not in summary
