"""Exercise stored results and finding navigation using synthetic data."""

import json
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from policy_support import finding, module, plugin, record, sealed
from rich.syntax import Syntax
from textual.containers import VerticalScroll
from textual.pilot import Pilot
from textual.widgets import Button, DataTable, Input, ListView, OptionList, Select, Static
from tui_render_support import quit_with_ctrl_q, render_text

from sarasec.baseline import LineMap
from sarasec.config.loader import load_manifest
from sarasec.config.schema import Waiver
from sarasec.core.store import Store, TriageAction
from sarasec.findings.models import (
    BaselineRelation,
    CheckoutProvenance,
    Confidence,
    Coverage,
    ModuleStatus,
    RawFinding,
    RunStatus,
    Severity,
    Span,
)
from sarasec.findings.normalizer import normalize_findings
from sarasec.policy import evaluate
from sarasec.tui.app import WorkbenchApp
from sarasec.tui.coordinator import CoordinatorPreviewScreen
from sarasec.tui.export import ExportScreen
from sarasec.tui.findings import FindingLocationScreen, FindingScreen, HistoryScreen, ResultsScreen
from sarasec.tui.footer import ShortcutFooter, ShortcutKey
from sarasec.tui.models import RegistryTargetSource
from sarasec.tui.modules import ModulesScreen
from sarasec.tui.overview import TargetOverviewScreen
from sarasec.tui.triage import TriageScreen
from sarasec.tui.waivers import WaiverProposalScreen, can_propose_waiver


def app_with_target(tmp_path: Path) -> tuple[WorkbenchApp, Store]:
    path = Path("examples/targets/demo/sarasec.yaml").resolve()
    loaded = load_manifest(path)
    store = Store(tmp_path / "state")
    store.register_target(
        loaded.manifest.target.id, loaded.manifest.target.repository, path, loaded.digest
    )
    return WorkbenchApp(RegistryTargetSource(store)), store


async def test_target_overview_shows_and_opens_only_the_latest_matching_run(
    tmp_path: Path,
) -> None:
    app, store = app_with_target(tmp_path)
    run = record(
        module(findings=(finding(),)),
        module("signals.posthog", (finding("advice"),), mode="advisory"),
        status=RunStatus.INCOMPLETE,
        head="long-\x1b[31m" + "a" * 90 + "-end",
        target="demo-app",
        repository="example-org/demo-app",
    )
    store.save_run(run)
    store.begin_run("other-target", "different", "2027-01-01T00:00:00+00:00")

    async with app.run_test(size=(100, 28)) as pilot:
        assert "o" not in app.active_bindings
        await pilot.press("down", "enter", "o")
        screen = app.screen
        assert isinstance(screen, TargetOverviewScreen)
        details = screen.query_one("#overview-run", Static)
        await until(pilot, lambda: screen.record is not None, "target summary")
        rendered = render_text(details.content)
        assert "incomplete" in rendered and "not evaluated" in rendered
        assert "Checks 1" in rendered and "Advisory 1" in rendered
        assert "analyzed 5 files" in rendered and "Coverage and notes" in rendered
        assert "Checkout observations  not recorded" in rendered
        assert "\x1b" not in rendered and "[31m" not in rendered
        assert "long-" in rendered

        await pilot.resize_terminal(80, 12)
        viewport = screen.query_one("#overview-content", VerticalScroll)
        await until(pilot, lambda: viewport.max_scroll_y > 0, "short overview")
        await pilot.resize_terminal(36, 12)
        footer = screen.query_one(ShortcutFooter)

        def compact_footer_is_laid_out() -> bool:
            keys = list(footer.query(ShortcutKey))
            return (
                footer.region.width == 36
                and bool(keys)
                and all(
                    key.region.area and footer.region.contains_region(key.region) for key in keys
                )
            )

        await until(pilot, compact_footer_is_laid_out, "compact footer key layout")
        keys = list(footer.query(ShortcutKey))
        assert {key.active.binding.action for key in keys} == {
            "back",
            "open_results",
            "reload",
            "help",
            "quit",
        }
        assert all(key.region.area and footer.region.contains_region(key.region) for key in keys)
        narrow = render_text(details.content, width=36)
        assert "Outcome" in narrow and "Coverage:" in narrow
        assert "-end" in narrow
        await pilot.press("end")
        await until(
            pilot, lambda: viewport.scroll_y == viewport.max_scroll_y > 0, "overview bottom"
        )

        await pilot.press("enter")
        assert isinstance(app.screen, ResultsScreen)
        assert app.screen.record == run
        assert app.screen.store is store
        assert "o" not in app.screen.active_bindings
        await pilot.press("escape")
        assert app.screen_stack[-1] is screen
        assert screen.focused is viewport and viewport.scroll_y > 0
        await pilot.resize_terminal(100, 28)
        wide = render_text(details.content, width=100)
        assert "Coverage and notes" in wide

        store.begin_run("new-attempt", run.target_id, "2027-01-02T00:00:00+00:00")
        await pilot.press("f5")
        await until(
            pilot,
            lambda: "No stored report is available" in str(details.render()),
            "unfinished attempt summary",
        )
        assert "running" in str(details.render())
        assert not screen.check_action("open_results", ())
        await pilot.press("enter")
        assert app.screen_stack[-1] is screen
    assert store.get_run(run.run_id) == run


async def test_target_overview_handles_runs_with_the_same_start_time(tmp_path: Path) -> None:
    app, store = app_with_target(tmp_path)
    run = record(
        module(), target="demo-app", repository="example-org/demo-app", head="declared-head"
    ).model_copy(
        update={
            "checkout": CheckoutProvenance(
                observed_head="before-head",
                head_after="after-head",
                state_before="clean",
                state_after="clean",
                revision_matches=False,
            )
        }
    )
    store.save_run(run)
    async with app.run_test(size=(100, 28)) as pilot:
        await pilot.press("down", "enter", "o")
        screen = app.screen
        assert isinstance(screen, TargetOverviewScreen)
        details = screen.query_one("#overview-run", Static)
        await until(pilot, lambda: screen.record is not None, "target summary")
        summary = render_text(details.content)
        assert "Observed head before  before-head" in summary
        assert "Observed head after  after-head" in summary
        assert "Declared head matches pre-run HEAD  no" in summary

        store.begin_run("z-later", run.target_id, run.started_at)
        await pilot.press("f5")
        await until(
            pilot,
            lambda: "Multiple runs share the latest start time" in str(details.content),
            "ambiguous latest start time",
        )
        assert screen.record is None
        await pilot.press("enter")
        assert app.screen_stack[-1] is screen
        await pilot.press("h")
        assert isinstance(app.screen, HistoryScreen)


async def test_target_overview_shortcut_appears_for_invalid_target(tmp_path: Path) -> None:
    store = Store(tmp_path / "state")
    store.register_target(
        "missing-target", "example-org/demo-app", tmp_path / "missing.yaml", "digest"
    )
    app = WorkbenchApp(RegistryTargetSource(store))
    async with app.run_test(size=(100, 24)) as pilot:
        targets = app.screen
        await pilot.press("down", "enter")
        await click_footer_key(
            pilot, targets, "o", lambda: isinstance(app.screen, TargetOverviewScreen)
        )
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, TargetOverviewScreen)
                and bool(app.screen.query("#overview-run"))
            ),
            "invalid target overview to mount",
        )
        overview = app.screen
        assert "Manifest invalid" in str(overview.query_one("#overview-target", Static).content)
        latest = overview.query_one("#overview-run", Static)
        await until(pilot, lambda: "No runs recorded" in str(latest.content), "empty history")
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is targets, "return to Targets")


async def test_target_overview_rejects_a_report_for_another_repository(tmp_path: Path) -> None:
    app, store = app_with_target(tmp_path)
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "o")
        screen = app.screen
        assert isinstance(screen, TargetOverviewScreen)
        details = screen.query_one("#overview-run", Static)
        await until(pilot, lambda: "No runs recorded" in str(details.render()), "empty history")
        assert not screen.check_action("open_results", ())

        other = record(module(), target="demo-app", repository="example-org/other-repository")
        store.save_run(other)
        await pilot.press("f5")
        await until(
            pilot,
            lambda: "different target or repository" in str(details.render()),
            "repository mismatch",
        )
        assert not screen.check_action("open_results", ())


async def test_coordinator_preview_shows_only_the_run_summary(tmp_path: Path) -> None:
    from sarasec.remote.summary import summarize

    app, store = app_with_target(tmp_path)
    sensitive_path = "src/sensitive.py"
    run = sealed(
        record(
            module(findings=(finding(path=sensitive_path),)),
            target="demo-app",
            repository="example-org/demo-app",
            head="a" * 40,
        ).model_copy(update={"run_id": "a" * 32})
    )
    store.save_run(run)
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.press("down", "enter", "h", "enter", "s")
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, CoordinatorPreviewScreen)
                and bool(app.screen.query("#coordinator-summary"))
            ),
            "coordinator preview to mount",
        )
        preview = app.screen.query_one("#coordinator-summary", Static)
        await until(
            pilot, lambda: "Run metadata and counts only" in render_text(preview.content), "summary"
        )
        assert sensitive_path not in render_text(preview.content)
        field = app.screen.query_one("#coordinator-origin", Input)
        await until(pilot, lambda: field.has_focus, "coordinator origin focus")
        viewport = app.screen.query_one("#coordinator-content", VerticalScroll)
        await pilot.press("down")
        await until(pilot, lambda: viewport.has_focus, "coordinator preview focus")
        await pilot.press("home")
        await until(pilot, lambda: viewport.scroll_y == 0, "the top of the preview")
        await pilot.press("up")
        await until(pilot, lambda: field.has_focus, "focus returns from the top of the preview")
        await pilot.press("down")
        await until(pilot, lambda: viewport.has_focus, "coordinator preview focus")
        await pilot.press("v")
        await until(pilot, lambda: isinstance(preview.content, Syntax), "the JSON preview")
        assert isinstance(preview.content, Syntax)
        assert sensitive_path not in preview.content.code
        assert json.loads(preview.content.code) == summarize(run).model_dump(mode="json")
        status = app.screen.query_one("#coordinator-destination", Static)
        await pilot.press("tab")
        await until(pilot, lambda: field.has_focus, "coordinator origin focus")
        field.insert_text_at_cursor("https://coordinator.example\x1b[31m")
        assert not field.value
        field.value = "https://secret@coordinator.example"
        await pilot.press("enter")
        await until(pilot, lambda: "credentials" in str(status.content), "credential validation")
        assert "secret" not in str(status.content)
        field.value = " https://coordinator.example "
        await until(pilot, lambda: not str(status.content), "previous validation to clear")
        await pilot.press("enter")
        await until(
            pilot, lambda: "Enter an HTTPS origin" in str(status.content), "whitespace validation"
        )
        field.value = "https://coordinator.example"
        await until(pilot, lambda: not str(status.content), "invalid origin to clear")
        await pilot.press("enter")
        await until(
            pilot,
            lambda: "https://coordinator.example:443" in str(status.content),
            "normalized coordinator destination",
        )
        await pilot.resize_terminal(36, 12)
        await until(pilot, lambda: viewport.has_focus, "validated origin moves focus to preview")
        await pilot.press("end")
        await until(pilot, lambda: viewport.scroll_y > 0, "scrolled JSON")
        await pilot.press("v")
        await until(
            pilot,
            lambda: (
                viewport.scroll_y == 0
                and "Run metadata and counts only" in render_text(preview.content)
            ),
            "summary at top",
        )
        await pilot.press("escape")
        assert isinstance(app.screen, ResultsScreen)


async def test_advisory_findings_have_a_separate_results_view(tmp_path: Path) -> None:
    app, store = app_with_target(tmp_path)
    run = record(
        module(findings=(finding("lint", rule="LINT"),)),
        module(
            key="assist.llm_review",
            findings=(
                finding("suggestion", rule="SUGGESTION").model_copy(
                    update={"evidence_excerpt": "model_suggestion; source run synthetic"}
                ),
            ),
            mode="advisory",
        ).model_copy(
            update={
                "coverage": Coverage(
                    analyzed=1,
                    unit="advisory inputs",
                    detail=(
                        "Diagnostic metadata. openai/example. "
                        "Estimated maximum cost: $0.010000 USD."
                    ),
                )
            }
        ),
        module(
            key="signals.posthog",
            findings=(
                finding("runtime", rule="RUNTIME").model_copy(
                    update={
                        "remediation_guidance": "Review the issue in PostHog: https://posthog.example/issue/1/"
                    }
                ),
            ),
            mode="advisory",
            reason=(
                "One PostHog window; no static code analysis\x1b[2J\n"
                "Authorization: [REDACTED] synthetic-archived-value"
            ),
        ),
        target="demo-app",
    )
    registered = store.get_target("demo-app")
    assert registered is not None
    run = evaluate(run, load_manifest(Path(registered.manifest_path)).manifest)
    store.save_run(run)
    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("down", "enter", "h", "enter")
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, ResultsScreen)
                and len(app.screen.query("#findings-list ListItem")) == 1
                and isinstance(app.focused, ListView)
                and app.focused.id == "findings-list"
            ),
            "regular findings to mount",
        )
        results = app.screen
        assert isinstance(results, ResultsScreen)
        assert [finding.rule_id for _, finding in results.findings] == ["LINT"]
        assert results.query("#policy-context")
        heading = results.query_one("#findings-heading", Static)
        assert "A · Advisory results (2)" in str(heading.render()) and heading.region.height == 1
        normal_modules = render_text(results.query_one("#results-modules", Static).content)
        assert "quality.ruff" in normal_modules and "signals.posthog" not in normal_modules
        await pilot.press("a")
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, ResultsScreen)
                and app.screen.advisory
                and len(app.screen.query("#findings-list ListItem")) == 2
                and isinstance(app.focused, ListView)
                and app.focused.id == "findings-list"
            ),
            "advisory findings to mount",
        )
        advisories = app.screen
        assert isinstance(advisories, ResultsScreen) and advisories.advisory
        assert [finding.rule_id for _, finding in advisories.findings] == ["SUGGESTION", "RUNTIME"]
        assert not advisories.query("#policy-context")
        advisory_modules = render_text(advisories.query_one("#results-modules", Static).content)
        assert "Authorization: [REDACTED]" in " ".join(advisory_modules.split())
        assert "synthetic-archived-value" not in advisory_modules
        await pilot.press("up", "enter")
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, FindingScreen) and bool(app.screen.query("#finding-detail"))
            ),
            "model advisory detail",
        )
        suggestion = render_text(app.screen.query_one("#finding-detail", Static).content)
        assert "ADVISORY · HUMAN REVIEW" in suggestion
        assert "Diagnostic metadata. openai/example" in suggestion
        assert "Estimated maximum cost: $0.010000 USD" in suggestion
        assert "model_suggestion; source run synthetic" in suggestion
        assert "PostHog window" not in suggestion
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is advisories, "return from model advisory")
        await pilot.press("slash")
        search = advisories.query_one("#findings-search", Input)
        await until(pilot, lambda: search.has_focus, "advisory search focus")
        search.value = "module:signals.posthog rule:RUNTIME"
        await pilot.press("enter")
        listing = advisories.query_one("#findings-list", ListView)
        await until(
            pilot,
            lambda: (
                listing.has_focus
                and len(listing.children) == 1
                and [finding.rule_id for _, finding in advisories.findings] == ["RUNTIME"]
            ),
            "filtered advisory findings",
        )
        await pilot.press("enter")
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, FindingScreen) and bool(app.screen.query("#finding-detail"))
            ),
            "advisory finding detail",
        )
        detail = str(app.screen.query_one("#finding-detail", Static).render())
        assert "ADVISORY" in detail and "RUNTIME" in detail and "SUGGESTION" not in detail
        assert "One PostHog window; no static code analysis" in detail
        assert "https://posthog.example/issue/1/" in detail
        assert "Estimated maximum cost" not in detail and "\x1b" not in detail
        assert "Authorization: [REDACTED]" in detail and "synthetic-archived-value" not in detail
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is advisories, "return to advisory findings")
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is results, "return to regular findings")
    assert store.get_run(run.run_id) == run


def test_finding_triage_refuses_a_replaced_report(tmp_path: Path) -> None:
    import sqlite3
    from datetime import UTC, datetime, timedelta

    from sarasec.core.store import StoreError

    _, store = app_with_target(tmp_path)
    item = finding()
    run = sealed(record(module(findings=(item,)), target="demo-app"))
    store.save_run(run)
    legacy = run.model_dump(mode="json", exclude={"checkout"})
    with sqlite3.connect(store.path) as conn:
        conn.execute(
            "UPDATE runs SET report_json = ? WHERE run_id = ?", (json.dumps(legacy), run.run_id)
        )
    subject = ("quality.ruff", item.finding_id, item.fingerprint)
    expires_on = datetime.now(UTC).date() + timedelta(days=1)

    def acknowledge() -> None:
        store.add_finding_triage(
            run,
            *subject,
            TriageAction.ACKNOWLEDGED,
            owner="Quality Team",
            reason="Confirm the failing case.",
            expires_on=expires_on,
        )

    acknowledge()
    history = store.list_finding_triage(run, *subject)
    assert history
    stored = store.get_run(run.run_id)
    assert stored == run
    store.save_run(stored)
    assert store.list_finding_triage(stored, *subject) == history
    replacement = sealed(run.model_copy(update={"head_sha": "b" * 40}))
    assert replacement.head_sha != run.head_sha
    store.save_run(replacement)
    with pytest.raises(StoreError, match="Reopen the finding"):
        acknowledge()
    assert store.get_run(run.run_id) == replacement
    assert not store.list_finding_triage(replacement, *subject)


@pytest.mark.parametrize("configured", [None, "local\x1b[31m", "x" * 101])
async def test_triage_leaves_owner_blank_for_missing_or_invalid_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, configured: str | None
) -> None:
    if configured is None:
        monkeypatch.delenv("SARASEC_TRIAGE_OWNER", raising=False)
    else:
        monkeypatch.setenv("SARASEC_TRIAGE_OWNER", configured)
    app, store = app_with_target(tmp_path)
    item = finding()
    run = record(module(findings=(item,)), target="demo-app")
    store.save_run(run)
    async with app.run_test() as pilot:
        screen = TriageScreen(store, run, "quality.ruff", item)
        await app.push_screen(screen)
        save = screen.query_one("#triage-save", Button)
        await until(pilot, lambda: not save.disabled, "triage to load")
        assert screen.query_one("#triage-owner", Input).value == ""


async def test_finding_triage_persists_decisions_without_mutating_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from textual.widgets import Select

    app, store = app_with_target(tmp_path)
    item = finding()
    run = record(module(findings=(item,)), target="demo-app")
    store.save_run(run)
    started, release = threading.Event(), threading.Event()
    release.set()
    write = store.add_finding_triage

    def blocked_write(*args: Any, **kwargs: Any) -> None:
        started.set()
        if not release.wait(10):
            raise RuntimeError("The test did not release the triage worker.")
        write(*args, **kwargs)

    monkeypatch.setattr(store, "add_finding_triage", blocked_write)
    monkeypatch.setenv("SARASEC_TRIAGE_OWNER", " Local Reviewer ")
    async with app.run_test(size=(100, 32)) as pilot:
        await until(
            pilot,
            lambda: isinstance(app.focused, ListView) and bool(app.focused.children),
            "the target row to mount",
        )
        await pilot.press("down", "enter")
        await until(
            pilot,
            lambda: app.selected_target is not None and app.selected_target.id == "demo-app",
            "the target to be selected",
        )
        await pilot.press("h")
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, HistoryScreen)
                and app.screen.run_ids == [run.run_id]
                and isinstance(app.focused, ListView)
                and app.focused.id == "history-list"
                and app.focused.index == 0
            ),
            "the stored run to be selected",
        )
        await pilot.press("enter")
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, ResultsScreen)
                and isinstance(app.focused, ListView)
                and app.focused.id == "findings-list"
                and app.focused.index == 0
            ),
            "the stored finding to be selected",
        )
        await pilot.press("enter")
        await until(
            pilot,
            lambda: isinstance(app.screen, FindingScreen) and app.screen.is_mounted,
            "the finding detail to mount",
        )
        await pilot.press("t")
        await until(
            pilot,
            lambda: isinstance(app.screen, TriageScreen) and app.screen.is_mounted,
            "triage to mount",
        )
        screen = app.screen
        assert isinstance(screen, TriageScreen)
        save = screen.query_one("#triage-save", Button)
        await until(pilot, lambda: not save.disabled, "triage history to load")

        owner = screen.query_one("#triage-owner", Input)
        assert owner.value == "Local Reviewer"
        owner.value = "Acknowledgement draft"
        action = screen.query_one("#triage-action", Select)
        await until(pilot, lambda: action.has_focus, "triage action focus")
        await pilot.press("enter")
        options = action.query_one(OptionList)
        await until(pilot, lambda: options.has_focus, "triage action menu focus")
        await pilot.press("down")
        await until(pilot, lambda: options.highlighted == 1, "assignment choice highlight")
        await pilot.press("enter")
        await until(
            pilot,
            lambda: (
                action.has_focus and action.value == TriageAction.ASSIGNED and owner.value == ""
            ),
            "assignment choice and its owner draft",
        )
        await pilot.press("down")
        await until(pilot, lambda: owner.has_focus, "assignment owner focus")
        owner.value = "[Quality Team]x"
        action.value = TriageAction.ACKNOWLEDGED
        await until(pilot, lambda: owner.value == "Acknowledgement draft", "acknowledgement draft")
        action.value = TriageAction.ASSIGNED
        await until(pilot, lambda: owner.value == "[Quality Team]x", "assignment draft")
        await pilot.press("end", "backspace", "enter")
        reason = screen.query_one("#triage-reason", Input)
        assert reason.has_focus
        reason.value = "Confirm the failing case."

        expiry = screen.query_one("#triage-expiry", Input)
        default_expiry = expiry.value
        expiry.value = "2000-01-01"
        assert await pilot.click("#triage-save")
        status = screen.query_one("#triage-status", Static)
        await until(pilot, lambda: "today or later" in str(status.render()), "past expiry error")
        await until(
            pilot, lambda: not save.disabled and not save.has_class("-active"), "save to be ready"
        )
        expiry.value = default_expiry

        started.clear()
        release.clear()
        try:
            assert await pilot.click("#triage-save")
            await until(pilot, started.is_set, "triage write to start")
            assert save.disabled
            await pilot.press("escape")
            assert screen.saving
            assert app.screen is screen
        finally:
            release.set()
        history = screen.query_one("#triage-history", Static)
        await until(pilot, lambda: "[Quality Team]" in str(history.render()), "saved decision")
        await until(pilot, lambda: not save.disabled, "triage write to finish")
        assert "assigned" in str(history.render())
        await pilot.press("escape")
        await until(
            pilot, lambda: isinstance(app.screen, FindingScreen), "return to finding detail"
        )
        await pilot.press("t")
        await until(
            pilot,
            lambda: isinstance(app.screen, TriageScreen) and app.screen.is_mounted,
            "triage to reopen",
        )
        reopened = app.screen.query_one("#triage-history", Static)
        await until(
            pilot,
            lambda: "Confirm the failing case." in str(reopened.render()),
            "reopened decision",
        )

    subject = ("quality.ruff", item.finding_id, item.fingerprint)
    records = store.list_finding_triage(run, *subject)
    assert len(records) == 1 and records[0].owner == "[Quality Team]"
    assert not store.list_finding_triage(run, "security.sast", item.finding_id, item.fingerprint)
    store.save_run(run)
    assert store.list_finding_triage(run, *subject) == records
    assert store.get_run(run.run_id) == run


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
        history = app.screen
        assert app.active_bindings["enter"].binding.description == "Open run"
        await pilot.press("h")
        assert app.screen is history
        assert "h" not in app.active_bindings
        await pilot.press("enter")
        assert isinstance(app.screen, ResultsScreen)
        summary = str(app.screen.query_one("#results-summary", Static).render())
        assert "incomplete" in summary and "Policy: not evaluated" in summary
        module_text = render_text(app.screen.query_one("#results-modules", Static).content)
        assert "scanner unavailable" in module_text and "analyzed 5 files" in module_text
        listing = app.screen.query_one("#findings-list", ListView)
        assert app.focused is listing
        assert app.active_bindings["enter"].binding.description == "Open finding"
        await pilot.press("enter")
        assert isinstance(app.screen, FindingScreen)
        detail = str(app.screen.query_one("#finding-detail", Static).render())
        assert "SYN001" in detail and "src/example.py:3" in detail
        assert "example evidence" in detail and "fix it" in detail
        await pilot.press("w")
        assert isinstance(app.screen, FindingScreen)
        scroll = app.screen.query_one("#finding-content", VerticalScroll)
        await pilot.press("end")
        for _ in range(30):
            if scroll.scroll_y == scroll.max_scroll_y:
                break
            await pilot.pause(0.1)
        assert scroll.max_scroll_y > 0 and scroll.scroll_y == scroll.max_scroll_y
        await pilot.press("escape", "escape", "escape")
        assert not isinstance(app.screen, HistoryScreen)


async def test_blocking_finding_exports_a_reviewable_waiver(tmp_path: Path) -> None:
    app, store = app_with_target(tmp_path)
    target = store.get_target("demo-app")
    assert target is not None
    path = Path(target.manifest_path)
    original = path.read_bytes()
    item = finding(occurrences=2)
    baseline = record(module(), head="b" * 40, target=target.id, repository=target.repository)
    run = evaluate(
        record(module(findings=(item,)), target=target.id, repository=target.repository),
        load_manifest(path).manifest,
        baseline=baseline,
    )
    assert run.verdict is not None and len(run.verdict.blocking) == 1
    store.save_run(run)
    async with app.run_test(size=(100, 35)) as pilot:
        await pilot.press("down", "enter", "h", "enter", "enter", "w")
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, WaiverProposalScreen)
                and bool(app.screen.query("#waiver-save"))
                and (focused := app.screen.focused) is not None
                and focused.id == "waiver-reason"
            ),
            "the waiver form to mount and receive focus",
        )
        assert isinstance(app.screen, WaiverProposalScreen)
        screen = app.screen
        save = screen.query_one("#waiver-save", Button)
        preview = screen.query_one("#waiver-preview", Button)
        assert save.disabled
        assert screen.focused is screen.query_one("#waiver-reason", Input)
        await pilot.press("down")
        assert screen.focused is screen.query_one("#waiver-approver", Input)
        await pilot.press("up", "enter")
        assert screen.focused is screen.query_one("#waiver-approver", Input)
        screen.query_one("#waiver-reason", Input).value = "Approved maintenance window requested."
        screen.query_one("#waiver-approver", Input).value = "Policy Team"
        destination = tmp_path / "proposal.yaml"
        screen.query_one("#waiver-destination", Input).value = str(destination)
        await pilot.pause()
        assert await pilot.click(preview)
        await until(pilot, lambda: not save.disabled, "the waiver preview to enable Save")
        assert not destination.exists()
        screen.query_one("#waiver-reason", Input).value = "Follow-up during the next release."
        await until(
            pilot, lambda: save.disabled and not preview.has_class("-active"), "an edited preview"
        )
        assert await pilot.click(preview)
        await until(pilot, lambda: not save.disabled, "the updated waiver preview")
        assert await pilot.click(save)
        await until(pilot, destination.exists, "the saved waiver file")
        raw = yaml.safe_load(destination.read_text(encoding="utf-8"))
        waiver = Waiver.model_validate(raw["waivers"][0])
        assert (waiver.module, waiver.fingerprint, waiver.occurrences) == (
            "quality.ruff",
            item.fingerprint,
            2,
        )
        assert (waiver.approver, waiver.reason) == (
            "Policy Team",
            "Follow-up during the next release.",
        )
        await until(pilot, lambda: not save.has_class("-active"), "Save to accept another click")
        assert await pilot.click(save)
        status = screen.query_one("#waiver-status", Static)
        await until(pilot, lambda: "already exists" in str(status.render()), "overwrite refusal")
        await pilot.press("escape")
        assert isinstance(app.screen, FindingScreen)
    assert path.read_bytes() == original
    assert store.get_run(run.run_id) == run


@pytest.mark.parametrize("replaced", [False, True])
def test_regression_waiver_proposal_respects_occurrence_replacement(
    tmp_path: Path, replaced: bool
) -> None:
    _, store = app_with_target(tmp_path)
    target = store.get_target("demo-app")
    assert target is not None
    old = finding(line=3)
    grown = finding(line=3, occurrences=2)
    baseline = record(
        module(findings=(old,)), head="b" * 40, target=target.id, repository=target.repository
    )
    run = evaluate(
        record(module(findings=(grown,)), target=target.id, repository=target.repository),
        load_manifest(Path(target.manifest_path)).manifest,
        baseline=baseline,
        lines=LineMap(files={grown.path: ((3, 1, 3, 1),)}) if replaced else None,
    )
    assert run.verdict is not None and len(run.verdict.blocking) == 1
    assert run.verdict.blocking[0].occurrences_replaced is replaced
    classified = run.modules[0].findings[0]
    assert can_propose_waiver("quality.ruff", classified, run) is not replaced
    legacy = run.model_dump(mode="json")
    del legacy["verdict"]["blocking"][0]["occurrences_replaced"]
    reopened = type(run).model_validate(legacy)
    assert not can_propose_waiver("quality.ruff", classified, reopened)
    # A legacy verdict must round-trip unchanged to preserve its original digest.
    assert reopened.model_dump(mode="json")["verdict"] == legacy["verdict"]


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
        text = render_text(app.screen.query_one("#results-modules", Static).content)
        assert "\x1b" not in text and "unsafe" in text and "bad�reason" in text
        assert "Coverage" in text and "not reported" in text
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
        baseline=BaselineSummary(
            state="unusable",
            reason="baseline mismatch\x1b[2J",
            uncompared={"security.sast": "scanner changed"},
        ),
        incomplete=("security.sast: no comparable baseline",),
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
        context = str(app.screen.query_one("#policy-context", Static).render())
        assert "Baseline: unusable" in context and "baseline mismatch" in context
        assert "security.sast: scanner changed" in context
        assert "Policy incomplete reasons:" in context
        assert "security.sast: no comparable baseline" in context
        assert "\x1b" not in context


async def test_findings_list_resizes_with_terminal(tmp_path: Path) -> None:
    app, store = app_with_target(tmp_path)
    store.save_run(record(module(findings=(finding(),)), target="demo-app"))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "h", "enter")
        listing = app.screen.query_one("#findings-list", ListView)
        short_height = listing.region.height
        await pilot.resize_terminal(100, 55)
        await pilot.pause()
        tall_height = listing.region.height
        assert short_height >= 5
        assert tall_height > short_height + 10
        await pilot.resize_terminal(80, 10)
        await pilot.pause()
        assert listing.region.height >= 5
        await pilot.press("enter")
        assert isinstance(app.screen, FindingScreen)


def test_finding_detail_preserves_multiline_evidence_and_sanitizes_text() -> None:
    from sarasec.tui.findings import render_finding

    item = finding(message="one\ntwo\x1b[2J").model_copy(
        update={"evidence_excerpt": "first line\nsecond line\x1b[2J"}
    )
    text = render_finding("quality.example", item).plain
    assert "first line\nsecond line" in text
    assert "one\ntwo" in text
    assert "\x1b" not in text
    assert "Not provided" in text


def test_module_results_align_columns_and_keep_long_names() -> None:
    from sarasec.tui.findings import render_modules

    first = module(key="quality.example", status=ModuleStatus.FINDINGS)
    second = module(key="security.example", status=ModuleStatus.INCOMPLETE, analyzed=0)
    long_name = "org.example." + "long-name-" * 5
    third = module(key=long_name, status=ModuleStatus.ERROR, reason="unavailable")
    report = render_modules((first, second, third))
    wide = render_text(report, width=100)
    one = next(line for line in wide.splitlines() if "quality.example" in line)
    two = next(line for line in wide.splitlines() if "security.example" in line)
    assert one.index("findings") == two.index("incomplete")
    assert "Coverage and notes" in wide
    narrow = render_text(report, width=36)
    assert "Outcome" in narrow and "Coverage:" in narrow
    assert "unavailable" in narrow
    assert all(len(line) <= 36 for line in narrow.splitlines())


@pytest.mark.parametrize("width", (36, 100))
def test_module_outcomes_stay_distinct_without_color(width: int) -> None:
    from sarasec.tui.findings import render_modules

    report = render_modules(
        (
            module(key="opt-out", status=ModuleStatus.DISABLED, analyzed=0),
            module(key="missing", status=ModuleStatus.INCOMPLETE, analyzed=0, reason="no adapter"),
            module(key="excluded", status=ModuleStatus.SKIPPED, analyzed=0),
            module(key="empty", status=ModuleStatus.INCOMPLETE, analyzed=0, reason="no data"),
            module(key="good", status=ModuleStatus.PASSED, analyzed=2),
        )
    )
    output = render_text(report, width=width)
    rows = ("opt-out", "missing", "excluded", "empty", "good")
    starts = [output.index(key) for key in rows] + [len(output)]
    assert starts == sorted(starts)
    expected = (
        ("disabled",),
        ("incomplete", "no adapter"),
        ("skipped",),
        ("incomplete", "no data"),
        ("passed", "analyzed 2"),
    )
    for start, stop, labels in zip(starts[:-1], starts[1:], expected, strict=True):
        row = output[start:stop]
        assert all(label in row for label in labels)
        assert ("passed" in row) == ("passed" in labels)
    assert all(len(line) <= width for line in output.splitlines())


async def test_findings_search_and_pagination(tmp_path: Path) -> None:
    from sarasec.tui.footer import ShortcutKey

    app, store = app_with_target(tmp_path)
    findings = tuple(
        finding(
            fp=f"finding-{i}", rule=f"RULE-{i:03d}", message=f"example {i}", path=f"src/item {i}.py"
        )
        for i in range(52)
    )
    store.save_run(record(module(findings=findings), target="demo-app"))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "h")
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, HistoryScreen)
                and app.screen.is_mounted
                and bool(app.screen.run_ids)
                and any(
                    listing.highlighted_child is not None
                    for listing in app.screen.query("#history-list").results(ListView)
                )
            ),
            "the mounted run history",
        )
        await pilot.press("enter")
        await until(
            pilot,
            lambda: isinstance(app.screen, ResultsScreen) and app.screen.is_mounted,
            "the mounted results screen",
        )
        assert isinstance(app.screen, ResultsScreen)
        screen = app.screen
        listing = screen.query_one("#findings-list", ListView)
        heading = screen.query_one("#findings-heading", Static)
        search = screen.query_one("#findings-search", Input)

        async def expect_page(count: int, label: str, first_rule: str) -> None:
            await until(
                pilot,
                lambda: (
                    len(screen.findings) == count
                    and len(listing.children) == count
                    and listing.has_focus
                    and listing.index == 0
                    and label in str(heading.render())
                ),
                f"the findings page {label}",
            )
            assert screen.findings[0][1].rule_id == first_rule

        async def open_finding(rule_id: str) -> None:
            await pilot.press("enter")
            await until(
                pilot,
                lambda: isinstance(pilot.app.screen, FindingScreen) and pilot.app.screen.is_mounted,
                f"the mounted detail for {rule_id}",
            )
            detail = pilot.app.screen
            assert rule_id in str(detail.query_one("#finding-detail", Static).render())
            await pilot.press("escape")
            await until(
                pilot,
                lambda: pilot.app.screen is screen and not detail.is_attached,
                "the results screen after closing the detail",
            )

        await expect_page(50, "1–50 of 52", "RULE-000")
        await pilot.press("right_square_bracket")
        await expect_page(2, "51–52 of 52", "RULE-050")
        await open_finding("RULE-050")
        await pilot.press("left_square_bracket")
        await expect_page(50, "1–50 of 52", "RULE-000")
        assert screen.page == 0
        await pilot.press("slash")
        await until(pilot, lambda: search.has_focus, "the search input")
        await pilot.press("r", "u", "l", "e", "minus", "0", "5", "1")
        assert search.value == "rule-051"
        await pilot.press("enter")
        await expect_page(1, "1–1 of 1", "RULE-051")
        await open_finding("RULE-051")
        await pilot.press("slash")
        await until(pilot, lambda: search.has_focus, "the search filter")
        search.value = 'rule:RULE-050 path:"src/item 50.py"'
        await pilot.press("enter")
        await expect_page(1, "1–1 of 1", "RULE-050")
        await pilot.press("slash")
        await until(
            pilot,
            lambda: (
                search.has_focus
                and all(key.active.binding.key != "c" for key in screen.query(ShortcutKey))
            ),
            "the search input and editing shortcuts",
        )
        search.value = "no-match"
        await pilot.press("enter")
        await until(
            pilot,
            lambda: (
                not listing.display
                and "No findings match" in str(heading.render())
                and "c" in app.active_bindings
            ),
            "the empty search results and clear shortcut",
        )
        assert app.active_bindings["c"].binding.description == "Clear search"
        await until(
            pilot,
            lambda: any(
                key.active.binding.key == "c" and key.active.enabled and key.is_on_screen
                for key in screen.query(ShortcutKey)
            ),
            "the current clear-search shortcut",
        )
        for _ in range(5):
            await click_footer_key(pilot, screen, "c", lambda: not screen.search_query)
            for _ in range(10):
                if not screen.search_query:
                    break
                await pilot.pause(0.1)
            if not screen.search_query:
                break
        await until(
            pilot,
            lambda: (
                len(screen.findings) == 50
                and len(screen.matches) == 52
                and not screen.search_query
                and len(listing.children) == 50
                and listing.index == 0
                and "1–50 of 52" in str(heading.render())
            ),
            "the cleared search and first page",
        )
        assert screen.search_query == "" and search.value == ""
        assert "c" not in app.active_bindings


async def test_cancel_search_keeps_selection_and_filter(tmp_path: Path) -> None:
    from textual.widgets import Input

    app, store = app_with_target(tmp_path)
    store.save_run(record(module(findings=(finding(),)), target="demo-app"))
    async with app.run_test(size=(80, 10)) as pilot:
        await pilot.press("down", "enter", "h", "enter", "slash")
        assert isinstance(app.screen, ResultsScreen)
        screen = app.screen
        field = screen.query_one("#findings-search", Input)
        await pilot.press("q", "p", "c", "left_square_bracket")
        assert field.value == "qpc["
        await pilot.press("escape")
        assert app.screen is screen and not field.display
        assert screen.search_query == "" and len(screen.findings) == 1
        assert app.focused is screen.query_one("#findings-list", ListView)
        await pilot.press("enter")
        assert isinstance(app.screen, FindingScreen)


def test_finding_columns_align_and_wrap_without_losing_values() -> None:
    from io import StringIO

    from rich.console import Console
    from rich.text import Text

    from sarasec.tui.findings import finding_column_widths, finding_table, location

    first = finding(fp="a", rule="A", path="x.py", message="first")
    second = finding(fp="b", rule="A-VERY-LONG-RULE-IDENTIFIER", path="src/long-file-name.py")
    widths = finding_column_widths([("one", first), ("two", second)])
    out = StringIO()
    console = Console(file=out, width=80, color_system=None)
    console.print(
        finding_table(
            widths, *(Text(s) for s in ("SEVERITY", "BASELINE", "RULE", "LOCATION", "MESSAGE"))
        )
    )
    for item in (first, second):
        console.print(
            finding_table(
                widths,
                *(
                    Text(s)
                    for s in (
                        item.severity.value.upper(),
                        item.baseline_relation.value,
                        item.rule_id,
                        location(item),
                        item.message,
                    )
                ),
            )
        )
    lines = out.getvalue().splitlines()
    assert lines[0].index("BASELINE") == lines[1].index("unclassified")
    assert lines[0].index("RULE") == lines[1].index("A")
    assert lines[0].index("LOCATION") == lines[1].index("x.py")
    assert "A-VERY-LONG-" in out.getvalue() and "IDENTIFIER" in out.getvalue()


async def test_target_details_do_not_repeat_footer_shortcuts(tmp_path: Path) -> None:
    app, _store = app_with_target(tmp_path)
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter")
        selection = str(app.query_one("#selection", Static).render())
        assert "demo-app" in selection
        assert "M: modules" not in selection and "P: plan" not in selection
        assert "H: history" not in selection


def test_results_actions_are_safe_before_screen_mount() -> None:
    screen = ResultsScreen(record(module(findings=(finding(),))))
    assert screen.check_action("search_findings", ()) is True
    assert screen.check_action("open_finding", ()) is False
    assert screen.check_action("next_page", ()) is False


async def test_history_rejects_malformed_stored_report(tmp_path: Path) -> None:
    import sqlite3

    app, store = app_with_target(tmp_path)
    store.save_run(record(target="demo-app"))
    with sqlite3.connect(store.path) as conn:
        conn.execute("UPDATE runs SET report_json = ? WHERE run_id = ?", ("{broken", "r1"))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter", "h", "enter")
        assert isinstance(app.screen, HistoryScreen)
        status = str(app.screen.query_one("#history-status", Static).render())
        assert "Cannot open run" in status
        await pilot.press("escape")
        assert not isinstance(app.screen, HistoryScreen)
    with sqlite3.connect(store.path) as conn:
        assert conn.execute(
            "SELECT report_json FROM runs WHERE run_id = ?", ("r1",)
        ).fetchone() == ("{broken",)


async def test_history_handles_run_removed_after_listing(tmp_path: Path) -> None:
    import sqlite3

    app, store = app_with_target(tmp_path)
    store.save_run(record(target="demo-app"))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter", "h")
        assert isinstance(app.screen, HistoryScreen)
        with sqlite3.connect(store.path) as conn:
            conn.execute("DELETE FROM runs WHERE run_id = ?", ("r1",))
        await pilot.press("enter")
        assert isinstance(app.screen, HistoryScreen)
        assert "no completed report" in str(
            app.screen.query_one("#history-status", Static).render()
        )
        await pilot.press("escape")
        assert not isinstance(app.screen, HistoryScreen)


async def test_history_rejects_run_replaced_by_another_target(tmp_path: Path) -> None:
    app, store = app_with_target(tmp_path)
    store.save_run(record(target="demo-app"))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.press("down", "enter", "h")
        assert isinstance(app.screen, HistoryScreen)
        store.save_run(record(target="other-target"))
        await pilot.press("enter")
        assert isinstance(app.screen, HistoryScreen)
        assert "Run target does not match" in str(
            app.screen.query_one("#history-status", Static).render()
        )
        stored = store.get_run("r1")
        assert stored is not None and stored.target_id == "other-target"


async def test_history_paginates_and_opens_older_runs(tmp_path: Path) -> None:
    app, store = app_with_target(tmp_path)
    for index in range(25):
        store.save_run(record(target="demo-app").model_copy(update={"run_id": f"run-{index:02d}"}))
    async with app.run_test(size=(80, 10)) as pilot:
        await pilot.press("down", "enter", "h")
        assert isinstance(app.screen, HistoryScreen)
        history = app.screen
        assert len(history.run_ids) == 20 and history.run_ids[0] == "run-00"
        assert "right_square_bracket" in app.active_bindings
        store.save_run(
            record(target="demo-app").model_copy(
                update={"run_id": "newer", "started_at": "2027-01-01T00:00:00+00:00"}
            )
        )
        await pilot.press("right_square_bracket")
        assert history.page == 1 and history.run_ids == [f"run-{i:02d}" for i in range(20, 25)]
        assert "right_square_bracket" not in app.active_bindings
        assert "left_square_bracket" in app.active_bindings
        await pilot.press("enter")
        assert isinstance(app.screen, ResultsScreen) and app.screen.record.run_id == "run-20"
        await pilot.press("escape", "left_square_bracket")
        assert app.screen is history and history.page == 0 and history.run_ids[0] == "newer"
        assert "left_square_bracket" not in app.active_bindings


async def click_footer_key(
    pilot: Any, screen: Any, key: str, action_finished: Callable[[], bool]
) -> None:
    """Click the key after the recomposed footer has a mouse target."""
    from sarasec.tui.footer import ShortcutKey

    for _ in range(100):
        # A replacement key can handle the event even when Pilot reports a miss.
        if action_finished():
            return
        for widget in screen.query(ShortcutKey):
            key_matches = widget.active.binding.key == key
            if key_matches and widget.region.area and await pilot.click(widget):
                return
        await pilot.pause(0.05)
    raise AssertionError(f"the footer never accepted a click on {key}")


async def until(pilot: Any, condition: Any, what: str) -> None:
    for _ in range(100):
        if condition():
            return
        await pilot.pause(0.05)
    raise AssertionError(f"timed out waiting for {what}")


async def test_history_footer_pages_and_rejects_moved_run(tmp_path: Path) -> None:
    import pytest

    from sarasec.core.store import StoreError

    app, store = app_with_target(tmp_path)
    for index in range(25):
        store.save_run(record(target="demo-app").model_copy(update={"run_id": f"run-{index:02d}"}))
    async with app.run_test(size=(100, 24)) as pilot:
        await pilot.press("down", "enter", "h")
        assert isinstance(app.screen, HistoryScreen)
        history = app.screen
        replacement = record(target="demo-app").model_copy(
            update={"run_id": "run-00", "started_at": "2000-01-01T00:00:00+00:00"}
        )
        with pytest.raises(StoreError, match="Cannot change the start time"):
            store.save_run(replacement)
        await until(pilot, lambda: len(history.run_ids) == 20, "the first history page")
        await click_footer_key(pilot, history, "right_square_bracket", lambda: history.page == 1)
        await until(pilot, lambda: history.page == 1, "the second history page")
        assert history.run_ids == [f"run-{i:02d}" for i in range(20, 25)]
        await click_footer_key(pilot, history, "left_square_bracket", lambda: history.page == 0)
        await until(pilot, lambda: history.page == 0, "the first history page again")
        assert history.run_ids[0] == "run-00"


async def open_export(pilot: Pilot[None]) -> ExportScreen:
    await pilot.press("e")
    await until(
        pilot,
        lambda: (
            isinstance(pilot.app.screen, ExportScreen)
            and pilot.app.screen.is_mounted
            and pilot.app.screen.format_select.value is not Select.BLANK
        ),
        "the mounted export form",
    )
    screen = pilot.app.screen
    assert isinstance(screen, ExportScreen)
    return screen


async def click_export_button(pilot: Pilot[None], screen: ExportScreen, selector: str) -> None:
    button = screen.query_one(selector, Button)
    await until(pilot, lambda: button.is_on_screen and not button.disabled, selector)
    assert await pilot.click(button)


async def test_export_from_results_saves_stored_verdict_without_overwriting(tmp_path: Path) -> None:
    from sarasec.findings.export import ExportFormat, export
    from sarasec.policy.engine import evaluate

    app, store = app_with_target(tmp_path)
    manifest = load_manifest(Path("examples/targets/demo/sarasec.yaml")).manifest
    run = evaluate(record(module(mode="audit"), target="demo-app"), manifest)
    store.save_run(run)
    output = tmp_path / "agent brief.json"

    async with app.run_test(size=(90, 20)) as pilot:
        await app.push_screen(ResultsScreen(run))
        screen = await open_export(pilot)
        screen.query_one("#export-format", Select).value = ExportFormat.AGENT_JSON
        screen.query_one("#export-path", Input).value = str(output)
        await click_export_button(pilot, screen, "#export-save")
        status = screen.query_one("#export-status", Static)
        await until(
            pilot, lambda: not screen.busy and "Saved agent-json" in str(status.render()), "save"
        )
        assert output.read_text(encoding="utf-8") == export(run, ExportFormat.AGENT_JSON)

        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, ResultsScreen), "results screen")
        output.write_text("keep this", encoding="utf-8")
        screen = await open_export(pilot)
        screen.query_one("#export-path", Input).value = str(output)
        status = screen.query_one("#export-status", Static)
        await click_export_button(pilot, screen, "#export-save")
        await until(
            pilot,
            lambda: not screen.busy and "already exists" in str(status.render()),
            "overwrite refusal",
        )
        assert output.read_text(encoding="utf-8") == "keep this"
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, ResultsScreen), "results screen")
        assert store.get_run(run.run_id) == run


async def test_export_legacy_run_offers_only_json(tmp_path: Path) -> None:
    from textual.widgets._select import InvalidSelectValueError

    from sarasec.findings.export import ExportFormat

    app, _ = app_with_target(tmp_path)
    async with app.run_test(size=(80, 12)) as pilot:
        await app.push_screen(ResultsScreen(record(target="demo-app")))
        selector = (await open_export(pilot)).format_select
        assert selector.value == ExportFormat.JSON
        for unavailable in set(ExportFormat) - {ExportFormat.JSON}:
            with pytest.raises(InvalidSelectValueError):
                selector.value = unavailable


async def test_export_preview_from_finding_detail_preserves_form(tmp_path: Path) -> None:
    from sarasec.findings.export import ExportFormat, export
    from sarasec.policy.engine import evaluate
    from sarasec.tui.export import ReportPreviewScreen

    app, _ = app_with_target(tmp_path)
    manifest = load_manifest(Path("examples/targets/demo/sarasec.yaml")).manifest
    run = evaluate(record(module(findings=(finding(),), mode="audit"), target="demo-app"), manifest)
    output = tmp_path / "preview-only.json"

    async with app.run_test(size=(90, 20)) as pilot:
        results = ResultsScreen(run)
        await app.push_screen(results)
        await until(
            pilot,
            lambda: any(
                listing.has_focus and listing.highlighted_child is not None
                for listing in results.query("#findings-list").results(ListView)
            ),
            "a selected finding in the focused list",
        )
        await pilot.press("enter")
        await until(
            pilot,
            lambda: isinstance(app.screen, FindingScreen) and app.screen.is_mounted,
            "the mounted finding detail",
        )
        assert isinstance(app.screen, FindingScreen)
        detail = app.screen
        form = await open_export(pilot)
        assert form.record is run
        selector = form.query_one("#export-format", Select)
        destination = form.query_one("#export-path", Input)
        selector.value = ExportFormat.AGENT_JSON
        destination.value = str(output)
        await click_export_button(pilot, form, "#export-preview")
        await until(
            pilot,
            lambda: isinstance(app.screen, ReportPreviewScreen) and app.screen.is_mounted,
            "the mounted report preview",
        )
        assert isinstance(app.screen, ReportPreviewScreen)
        assert app.screen.body == export(run, ExportFormat.AGENT_JSON)
        assert not output.exists()
        await pilot.press("escape")
        await until(
            pilot, lambda: pilot.app.screen is form and not form.busy, "the export form again"
        )
        assert selector.value == ExportFormat.AGENT_JSON
        assert destination.value == str(output)
        await pilot.press("escape")
        await until(pilot, lambda: pilot.app.screen is detail, "the finding detail again")


def test_report_preview_neutralizes_controls_and_caps_display() -> None:
    from sarasec.findings.export import ExportFormat
    from sarasec.tui.export import PREVIEW_LIMIT, ReportPreviewScreen

    screen = ReportPreviewScreen(ExportFormat.MARKDOWN, "first\n\x1b[2J" + "x" * PREVIEW_LIMIT)
    assert screen.body.startswith("first\n�[2J")
    assert len(screen.body) == PREVIEW_LIMIT
    assert "Save writes the full report" in screen.title_text


def test_export_preview_modes_and_suggested_filenames() -> None:
    from sarasec.findings.export import ExportFormat
    from sarasec.tui.export import DEFAULT_FILENAMES, ReportPreviewScreen

    for fmt in (ExportFormat.MARKDOWN, ExportFormat.SUMMARY):
        preview = ReportPreviewScreen(fmt, "# Heading")
        assert preview.rendered
        assert preview.check_action("toggle_view", ())
        assert DEFAULT_FILENAMES[fmt].endswith(".md")
    for fmt in (ExportFormat.JSON, ExportFormat.AGENT_JSON, ExportFormat.SARIF):
        preview = ReportPreviewScreen(fmt, '{"key": "value"}')
        assert not preview.rendered
        assert not preview.check_action("toggle_view", ())
        assert DEFAULT_FILENAMES[fmt].endswith((".json", ".sarif"))


async def test_export_form_arrows_move_focus_and_enter_opens_format(tmp_path: Path) -> None:
    from sarasec.policy.engine import evaluate

    app, _ = app_with_target(tmp_path)
    manifest = load_manifest(Path("examples/targets/demo/sarasec.yaml")).manifest
    run = evaluate(record(module(mode="audit"), target="demo-app"), manifest)

    async with app.run_test(size=(80, 18)) as pilot:
        form = ExportScreen(run)
        await app.push_screen(form)
        selector = form.format_select

        async def expect_focus(widget_id: str) -> None:
            await until(
                pilot,
                lambda: app.focused is not None and app.focused.id == widget_id,
                f"focus on {widget_id}",
            )

        await expect_focus("export-format")
        await pilot.press("enter")
        await until(
            pilot,
            lambda: (
                selector.expanded and app.focused is not None and app.focused.parent is selector
            ),
            "focus inside the expanded format list",
        )
        await pilot.press("down", "escape")
        await until(
            pilot, lambda: not selector.expanded and selector.has_focus, "the closed format list"
        )
        await pilot.press("down")
        await expect_focus("export-path")
        assert not selector.expanded
        await pilot.press("enter")
        await expect_focus("export-save")
        await pilot.press("down")
        await expect_focus("export-preview")
        await pilot.press("up")
        await expect_focus("export-save")
        await pilot.press("up")
        await expect_focus("export-path")


async def test_results_reserves_space_for_findings_in_short_terminal(tmp_path: Path) -> None:
    app, _ = app_with_target(tmp_path)
    findings = (finding("one"), finding("two"))
    modules = [
        module(key=f"check-{index}", findings=findings if index == 0 else ()) for index in range(12)
    ]
    run = record(*modules, target="demo-app")

    async with app.run_test(size=(80, 12)) as pilot:
        screen = ResultsScreen(run)
        await app.push_screen(screen)
        listing = screen.query_one("#findings-list", ListView)
        await until(
            pilot,
            lambda: len(listing.children) == 2 and listing.region.height >= 4,
            "room for two findings",
        )
        assert len(listing.children) == 2
        assert listing.children[1].region.bottom <= listing.content_region.bottom


@pytest.mark.parametrize("operation", ["save", "save_collision", "preview"])
async def test_ctrl_q_waits_for_active_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    from textual.widgets import Input

    from sarasec.tui.export import ExportScreen

    app, _ = app_with_target(tmp_path)
    exit_app = app.exit
    operation_finished = threading.Event()
    started = threading.Event()
    release = threading.Event()
    output = tmp_path / "report.json"

    def block(*args: object) -> None:
        started.set()
        if not release.wait(10):
            raise AssertionError("export worker was not released")

    def write(*args: object) -> Path:
        block(*args)
        try:
            if operation == "save_collision":
                raise FileExistsError(output)
            output.write_text("saved", encoding="utf-8")
            return output
        finally:
            operation_finished.set()

    def preview(*args: object) -> str:
        block(*args)
        operation_finished.set()
        return "{}"

    if operation != "preview":
        monkeypatch.setattr("sarasec.tui.export._write_report", write)
    else:
        monkeypatch.setattr("sarasec.tui.export.export", preview)
    async with app.run_test(size=(90, 24)) as pilot:
        form = ExportScreen(record(target="demo-app"))
        await app.push_screen(form)
        field = form.query_one("#export-path", Input)
        field.value = str(output)
        status = form.query_one("#export-status", Static)
        expected = {
            "save": "Saved json report",
            "save_collision": "destination already exists",
            "preview": "Preview finished",
        }[operation]
        exit_states: list[tuple[bool, bool, bool, str]] = []

        def capture_exit(*args: Any, **kwargs: Any) -> None:
            assert app.screen_stack[-1] is form
            exit_states.append(
                (operation_finished.is_set(), field.disabled, output.exists(), str(status.render()))
            )
            exit_app(*args, **kwargs)

        monkeypatch.setattr(app, "exit", capture_exit)
        action = "preview" if operation == "preview" else "save"
        try:
            await pilot.click(f"#export-{action}")
            await until(pilot, started.is_set, "export worker to start")
            await pilot.press("ctrl+q")
            assert form.quit_requested and app.is_running
            assert not output.exists()
        finally:
            release.set()
        await until(pilot, lambda: not app.is_running, "quit after export completes")
        assert len(exit_states) == 1
        finished, disabled, saved, message = exit_states[0]
        assert finished and disabled
        assert saved == (operation == "save")
        assert expected in message
        if saved:
            assert output.read_text(encoding="utf-8") == "saved"


async def test_export_suggested_name_and_folder_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from textual.widgets import Input, Select

    from sarasec.findings.export import ExportFormat, export
    from sarasec.policy.engine import evaluate
    from sarasec.tui.export import DEFAULT_FILENAMES, ExportScreen

    manifest = load_manifest(Path("examples/targets/demo/sarasec.yaml")).manifest
    run = evaluate(record(module(mode="audit"), target="demo-app"), manifest)
    app, _ = app_with_target(tmp_path)
    folder = tmp_path / "reports with spaces"
    folder.mkdir()
    monkeypatch.chdir(tmp_path)
    async with app.run_test(size=(90, 24)) as pilot:
        form = ExportScreen(run)
        await app.push_screen(form)
        field = form.query_one("#export-path", Input)
        selector = form.query_one("#export-format", Select)
        assert field.value == DEFAULT_FILENAMES[ExportFormat.MARKDOWN]
        selector.value = ExportFormat.SARIF
        await until(pilot, lambda: field.value.endswith(".sarif"), "SARIF filename")
        field.value = "custom-name.txt"
        selector.value = ExportFormat.AGENT_JSON
        await until(
            pilot,
            lambda: form.default_filename == DEFAULT_FILENAMES[ExportFormat.AGENT_JSON],
            "agent brief filename",
        )
        assert field.value == "custom-name.txt"
        field.value = folder.name
        output = folder / DEFAULT_FILENAMES[ExportFormat.AGENT_JSON]
        form.query_one("#export-save").focus()
        await pilot.press("enter")
        status = form.query_one("#export-status", Static)
        await until(pilot, lambda: "Saved" in str(status.render()), "export to folder")
        assert output.read_bytes() == export(run, ExportFormat.AGENT_JSON).encode()


def test_export_rejects_symbolic_links(tmp_path: Path) -> None:
    from sarasec.findings.export import ExportError, ExportFormat
    from sarasec.tui.export import _write_report

    folder = tmp_path / "real"
    folder.mkdir()
    folder_link = tmp_path / "folder-link"
    missing_link = tmp_path / "missing-link"
    try:
        folder_link.symlink_to(folder, target_is_directory=True)
        missing_link.symlink_to(tmp_path / "absent")
    except OSError:
        pytest.skip("This host does not permit symbolic links")
    for path in (folder_link, missing_link):
        with pytest.raises(ExportError, match="symbolic link"):
            _write_report(record(target="demo-app"), ExportFormat.JSON, path)
    assert not list(folder.iterdir())
    assert not (tmp_path / "absent").exists()


async def test_narrow_markdown_preview_toggles_without_writing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from textual.widgets import Markdown

    from sarasec.findings.export import ExportFormat
    from sarasec.tui.export import ReportPreviewScreen

    app, _ = app_with_target(tmp_path)
    before = set(tmp_path.iterdir())
    opened: list[str] = []
    monkeypatch.setattr(app, "open_url", opened.append)
    header = "# A report\n\n[external](https://example.invalid)\n\n"
    content = header + "界\x1b long text\n\n" * 1800
    async with app.run_test(size=(36, 12)) as pilot:
        preview = ReportPreviewScreen(ExportFormat.MARKDOWN, content)
        await app.push_screen(preview)
        markdown = preview.query_one(Markdown)
        source = preview.query_one("#report-preview-body", Static)
        viewport = preview.query_one("#report-preview", VerticalScroll)
        assert markdown.display and not source.display
        await until(pilot, lambda: markdown.source == preview.body, "rendered Markdown source")
        markdown.post_message(Markdown.LinkClicked(markdown, "https://example.invalid"))
        await pilot.pause()
        assert not opened
        assert "\x1b" not in preview.body and "界�" in preview.body
        assert preview.query_one("#report-preview-title", Static).region.height > 1
        await pilot.press("v")
        assert source.display and not markdown.display
        assert viewport.max_scroll_x == 0 and viewport.max_scroll_y > 0
        await pilot.press("v")
        assert markdown.display and not source.display
    assert set(tmp_path.iterdir()) == before


def test_save_keeps_bytes_after_preview_cutoff(tmp_path: Path) -> None:
    from sarasec.findings.export import ExportFormat, export
    from sarasec.tui.export import ReportPreviewScreen, _write_report

    run = record(module(findings=tuple(finding(str(i)) for i in range(30))), target="demo-app")
    report = export(run, ExportFormat.JSON)
    preview = ReportPreviewScreen(ExportFormat.JSON, report)
    assert len(preview.body) < len(report)
    path = _write_report(run, ExportFormat.JSON, tmp_path / "full.json")
    assert path.read_bytes() == report.encode()


@pytest.mark.parametrize("phase", ["destination", "dropdown", "preview"])
async def test_ctrl_q_quits_from_export_views(tmp_path: Path, phase: str) -> None:
    from sarasec.findings.export import ExportFormat
    from sarasec.tui.export import ExportScreen, ReportPreviewScreen

    app, _ = app_with_target(tmp_path)
    async with app.run_test(size=(80, 20)) as pilot:
        if phase == "preview":
            await app.push_screen(ReportPreviewScreen(ExportFormat.JSON, "{}"))
        else:
            form = ExportScreen(record(target="demo-app"))
            await app.push_screen(form)
            if phase == "dropdown":
                await pilot.press("enter")
                assert form.format_select.expanded
            else:
                await pilot.press("down")
                assert app.focused is not None and app.focused.id == "export-path"
        await quit_with_ctrl_q(app)


async def test_help_scrolls_in_a_short_terminal(tmp_path: Path) -> None:
    from sarasec.tui.app import HelpScreen

    app, _ = app_with_target(tmp_path)
    async with app.run_test(size=(48, 10)) as pilot:
        await pilot.press("question_mark")
        assert isinstance(app.screen, HelpScreen)
        viewport = app.screen.query_one("#help", VerticalScroll)
        await until(pilot, lambda: viewport.max_scroll_y > 0, "help overflow")
        await pilot.press("end")
        await until(pilot, lambda: viewport.scroll_y == viewport.max_scroll_y, "help bottom")


async def test_finding_location_copies_only_the_stored_coordinates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, store = app_with_target(tmp_path)
    run = record(
        module(findings=(finding(path="src/with spaces.py"),), provenance=plugin()),
        target="demo-app",
        repository="example-org/demo-app",
        head="declared-demo-head",
    ).model_copy(
        update={
            "checkout": CheckoutProvenance(
                observed_head="actual-head",
                head_after="another-head",
                state_before="dirty",
                state_after="clean",
                revision_matches=False,
            )
        }
    )
    store.save_run(run)
    copied: list[str] = []
    monkeypatch.setattr(app, "copy_to_clipboard", copied.append)
    async with app.run_test(size=(100, 28)) as pilot:
        await pilot.press("down", "enter", "h", "enter", "enter")
        detail = app.screen
        assert isinstance(detail, FindingScreen)
        await pilot.press("l")
        screen = app.screen
        assert isinstance(screen, FindingLocationScreen)
        await pilot.resize_terminal(36, 12)
        report = screen.query_one("#finding-location-report", Static)
        assert "declared-demo-head" in render_text(report.content)
        rendered = render_text(report.content)
        assert "Observed before  actual-head" in rendered
        assert "Observed after  another-head" in rendered
        assert "Declared head matches pre-run HEAD  no" in rendered
        assert "These coordinates may differ" in rendered
        assert "org.sarasec.quality" in rendered
        footer = screen.query_one(ShortcutFooter)

        def compact_footer_is_laid_out() -> bool:
            keys = list(footer.query(ShortcutKey))
            expected = {"back", "copy_location", "command_palette", "help", "quit"}
            return (
                footer.region.width == 36
                and {key.active.binding.action for key in keys} == expected
                and all(
                    key.region.area and footer.region.contains_region(key.region) for key in keys
                )
            )

        await until(pilot, compact_footer_is_laid_out, "compact location footer key layout")
        viewport = screen.query_one(VerticalScroll)
        assert screen.focused is viewport
        await pilot.press("end")
        await until(pilot, lambda: viewport.scroll_y > 0, "location viewport scroll")
        await pilot.press("c")
        assert copied == ["src/with spaces.py:3"]
        await pilot.press("escape")
        assert app.screen_stack[-1] is detail
    assert store.get_run(run.run_id) == run


@pytest.mark.parametrize(
    "path",
    ["../outside.py", "<no report>", "[REDACTED]", "src/home/alice/module.py", "src/" + "a" * 520],
)
async def test_finding_location_disables_copy_for_unusable_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    app, store = app_with_target(tmp_path)
    normalized = normalize_findings(
        [
            RawFinding(
                rule_id="E501",
                category="lint",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                path=path,
                message="synthetic issue",
                span=Span(line_start=3),
            )
        ],
        engine="ruff",
        engine_version="1.0",
        seen_at="2026-01-01T00:00:00+00:00",
    )
    run = record(
        module(findings=tuple(normalized)),
        target="demo-app",
        repository="example-org/demo-app",
    )
    store.save_run(run)
    copied: list[str] = []
    monkeypatch.setattr(app, "copy_to_clipboard", copied.append)
    async with app.run_test(size=(80, 12)) as pilot:
        await pilot.press("down", "enter", "h", "enter", "enter", "l")
        assert isinstance(app.screen, FindingLocationScreen)
        assert "c" not in app.screen.active_bindings
        await pilot.press("c")
        assert not copied


async def test_modules_show_latest_attempt_outcomes_and_do_not_reuse_old_report(
    tmp_path: Path,
) -> None:
    app, store = app_with_target(tmp_path)
    revision = "f" * 40
    run = record(
        module(findings=(finding(),), status=ModuleStatus.FINDINGS),
        target="demo-app",
        repository="example-org/demo-app",
        head=revision,
        status=RunStatus.INCOMPLETE,
    ).model_copy(update={"run_id": "a" * 32})
    store.save_run(run)
    store.begin_run("other-run", "other-target", "2027-01-01T00:00:00+00:00")
    async with app.run_test(size=(100, 28)) as pilot:
        await pilot.press("down", "enter", "m")
        screen = app.screen
        assert isinstance(screen, ModulesScreen)
        table = screen.query_one(DataTable)
        header = screen.query_one("#modules-recorded-run", Static)
        await until(pilot, lambda: revision in str(header.content), "recorded results")

        def row_text(key: str) -> str:
            return render_text(table.get_row_at(screen.visible_keys.index(key))[-1])

        assert "Last: findings" in row_text("quality.ruff")
        assert "Last: not in report" in row_text("quality.coverage")
        assert "Last:" not in row_text("integrations.ci_artifact_ingest")

        selected = screen.visible_keys.index("quality.coverage")
        ruff_row = screen.visible_keys.index("quality.ruff")
        table.move_cursor(row=ruff_row)
        await pilot.resize_terminal(80, 12)
        await until(pilot, lambda: table.ordered_columns[-1].width <= 20, "80-column grid")
        provider_column = table.ordered_columns[-1]
        assert provider_column.label.cell_len <= provider_column.width
        await until(
            pilot,
            lambda: table.size.height > 1 and "Last: findings" in table.render_line(1).text,
            "recorded result on the first visible data line",
        )
        assert table.cursor_row == ruff_row

        await pilot.resize_terminal(36, 12)
        await until(pilot, lambda: len(table.columns) == 2, "compact module grid")
        await until(
            pilot,
            lambda: table.size.height > 1 and "Last: findings" in table.render_line(1).text,
            "recorded result on the first compact data line",
        )
        assert table.cursor_row == ruff_row

        table.move_cursor(row=selected)
        await pilot.resize_terminal(100, 28)
        await until(pilot, lambda: len(table.columns) == 5, "wide module grid")
        assert "Last: findings" in row_text("quality.ruff")
        assert table.cursor_row == selected

        store.begin_run("new-attempt", run.target_id, "2027-01-02T00:00:00+00:00")
        await pilot.press("f5")
        await until(
            pilot,
            lambda: "No stored report is available" in str(header.content),
            "latest running attempt without report",
        )
        assert "running" in str(header.content)
        assert "Last:" not in row_text("quality.ruff")
        assert table.cursor_row == selected
    assert store.get_run(run.run_id) == run


def _committed_source(tmp_path: Path) -> tuple[Path, str]:
    import subprocess

    checkout = tmp_path / "source-checkout"
    checkout.mkdir()
    source = checkout / "src"
    source.mkdir()
    path = source / "a.py"
    path.write_text(
        "message = 'recorded source'\napi_key = 'synthetic-preview-secret-value'\n",
        encoding="utf-8",
    )
    (source / "multiline.txt").write_text(
        "before\n-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----\nafter\n",
        encoding="utf-8",
    )
    (source / "long.py").write_text("a" * 1025, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=checkout, check=True)
    subprocess.run(["git", "add", "src"], cwd=checkout, check=True)
    link = subprocess.check_output(
        ["git", "hash-object", "-w", "--stdin"], input="../outside.txt", cwd=checkout, text=True
    ).strip()
    subprocess.run(
        ["git", "update-index", "--add", "--cacheinfo", f"120000,{link},link.py"],
        cwd=checkout,
        check=True,
    )
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=SaraSec Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "Add synthetic source",
        ],
        cwd=checkout,
        check=True,
    )
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=checkout, text=True).strip()
    path.write_text("message = 'uncommitted source'\n", encoding="utf-8")
    return checkout, head


def test_source_excerpt_reads_committed_text_and_rejects_non_checkout_paths(tmp_path: Path) -> None:
    import subprocess

    from sarasec.tui.source_preview import read_source_excerpt

    checkout, head = _committed_source(tmp_path)
    excerpt, first, last = read_source_excerpt(checkout, head, "src/a.py", 2)
    assert (first, last) == (1, 2)
    assert "recorded source" in excerpt and "uncommitted source" not in excerpt
    assert "synthetic-preview-secret-value" not in excerpt and "[REDACTED]" in excerpt
    with pytest.raises(ValueError, match="checkout root"):
        read_source_excerpt(checkout / "src", head, "src/a.py", 1)
    with pytest.raises(ValueError, match="coordinates"):
        read_source_excerpt(checkout, head, "../a.py", 1)
    with pytest.raises(ValueError, match="outside"):
        read_source_excerpt(checkout, head, "src/a.py", 3)
    with pytest.raises(ValueError, match="regular file"):
        read_source_excerpt(checkout, head, "link.py", 1)
    with pytest.raises(ValueError, match="line numbering"):
        read_source_excerpt(checkout, head, "src/multiline.txt", 5)
    with pytest.raises(ValueError, match="line that exceeds"):
        read_source_excerpt(checkout, head, "src/long.py", 1)
    tree = subprocess.check_output(
        ["git", "rev-parse", "HEAD^{tree}"], cwd=checkout, text=True
    ).strip()
    with pytest.raises(ValueError, match="unavailable|exact commit"):
        read_source_excerpt(checkout, tree, "src/a.py", 1)


def test_source_preview_refuses_git_without_no_lazy_fetch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    from sarasec.tui.source_preview import read_source_excerpt

    commands: list[str] = []

    def old_git(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        commands.append(argv[-1])
        return subprocess.CompletedProcess(argv, 0, stdout=b"git version 2.45.0")

    monkeypatch.setattr(subprocess, "run", old_git)
    with pytest.raises(ValueError, match="requires Git 2.46"):
        read_source_excerpt(tmp_path, "a" * 40, "src/a.py", 1)
    assert commands == ["version"]


def test_source_preview_bounds_actual_blob_output() -> None:
    import os
    import sys

    from sarasec.tui.source_preview import _read_blob

    argv = (sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 100000)")
    with pytest.raises(ValueError, match="size limit"):
        _read_blob(argv, dict(os.environ))


async def test_finding_location_opens_committed_source_on_explicit_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sarasec.tui import source_preview
    from sarasec.tui.source_preview import SourcePreviewScreen

    reads: list[tuple[Path, str, str, int]] = []
    release = threading.Event()
    read = source_preview.read_source_excerpt

    def track(root: Path, revision: str, relative: str, line: int) -> tuple[str, int, int]:
        reads.append((root, revision, relative, line))
        if not release.wait(5):
            raise AssertionError("test did not release the source read")
        return read(root, revision, relative, line)

    monkeypatch.setattr(source_preview, "read_source_excerpt", track)

    checkout, head = _committed_source(tmp_path)
    app, store = app_with_target(tmp_path)
    normalized = normalize_findings(
        [
            RawFinding(
                rule_id="E501",
                category="lint",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                path="src/a.py",
                message="Synthetic issue",
                span=Span(line_start=2),
            )
        ],
        engine="ruff",
        engine_version="1",
        seen_at="2026-01-01T00:00:00+00:00",
    )
    run = record(
        module(findings=tuple(normalized)),
        target="demo-app",
        repository="example-org/demo-app",
        head=head,
    ).model_copy(
        update={
            "checkout": CheckoutProvenance(
                observed_head=head,
                head_after=head,
                state_before="clean",
                state_after="clean",
                revision_matches=True,
            )
        }
    )
    store.save_run(run)
    async with app.run_test(size=(80, 14)) as pilot:

        def list_can_open(selector: str) -> bool:
            return any(
                listing.has_focus and listing.highlighted_child is not None
                for listing in app.screen.query(selector).results(ListView)
            )

        await until(
            pilot,
            lambda: bool(app.query("#targets ListItem")) and app.query_one("#targets").has_focus,
            "the target list to be ready",
        )
        await pilot.press("down", "enter")
        await until(pilot, lambda: app.selected_target is not None, "the selected target")
        await pilot.press("h")
        await until(pilot, lambda: list_can_open("#history-list"), "the stored run to be ready")
        await pilot.press("enter")
        await until(pilot, lambda: list_can_open("#findings-list"), "the finding to be ready")
        await pilot.press("enter")
        await until(
            pilot,
            lambda: isinstance(app.screen, FindingScreen) and app.screen.is_mounted,
            "the finding detail to mount",
        )
        await pilot.press("l")
        await until(
            pilot,
            lambda: isinstance(app.screen, FindingLocationScreen) and app.screen.is_mounted,
            "the location view to mount",
        )
        location_screen = app.screen
        await pilot.press("s")
        await until(
            pilot,
            lambda: (
                isinstance(app.screen, SourcePreviewScreen)
                and bool(app.screen.query("#source-checkout"))
            ),
            "source setup",
        )
        screen = app.screen
        assert isinstance(screen, SourcePreviewScreen)
        field = screen.query_one("#source-checkout", Input)
        button = screen.query_one("#read-committed-file", Button)
        rendered = screen.query_one("#source-excerpt", Static)
        await until(pilot, lambda: field.has_focus, "checkout field focus")
        field.value = str(checkout)
        await pilot.press("enter")
        await until(pilot, lambda: button.has_focus, "explicit read button focus")
        assert not rendered.content and not reads
        await pilot.press("enter")
        try:
            await until(pilot, lambda: bool(reads), "an active source read")
            await pilot.press("escape")
            assert screen.is_active
        finally:
            release.set()
        await until(pilot, lambda: isinstance(rendered.content, Syntax), "committed source excerpt")
        excerpt = rendered.content
        assert isinstance(excerpt, Syntax)
        assert "recorded source" in excerpt.code and "uncommitted source" not in excerpt.code
        assert "synthetic-preview-secret-value" not in excerpt.code
        assert reads == [(checkout, head, "src/a.py", 2)]
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is location_screen, "return to finding location")
    assert store.get_run(run.run_id) == run
