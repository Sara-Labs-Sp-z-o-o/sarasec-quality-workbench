"""Open the TUI with an isolated, explicitly synthetic saved run for visual review."""

from __future__ import annotations

import argparse
import asyncio
import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

from textual.containers import VerticalScroll
from textual.widgets import Collapsible, Input, ListView, Static

from sarasec.config.loader import load_manifest
from sarasec.core.store import Store
from sarasec.findings.models import (
    Confidence,
    Coverage,
    Finding,
    ModuleResult,
    ModuleStatus,
    RunRecord,
    RunStatus,
    Severity,
    Span,
    VerificationStatus,
)
from sarasec.policy.engine import evaluate
from sarasec.tui.app import WorkbenchApp
from sarasec.tui.export import ExportScreen, ReportPreviewScreen
from sarasec.tui.findings import (
    ComparisonChangesScreen,
    ComparisonScreen,
    FindingCountsScreen,
    FindingScreen,
    HistoryScreen,
    ResultsScreen,
)
from sarasec.tui.models import RegistryTargetSource
from sarasec.tui.modules import ModulesScreen
from sarasec.tui.plan import PlanConfigurationScreen, PlanScreen
from sarasec.tui.run import RunScreen


async def capture_screenshots(
    app: WorkbenchApp, output: Path, rasterizer: str, *, review_set: bool = False
) -> None:
    output.mkdir(parents=True, exist_ok=True)

    def capture(filename: str) -> None:
        svg = app.export_screenshot(title="SaraSec Quality Workbench")
        # Preserve the leading spaces Textual uses between terminal cells and labels.
        svg = svg.replace("<text ", '<text xml:space="preserve" ')
        subprocess.run(
            [rasterizer, "--output", str(output / filename)],
            input=svg.encode("utf-8"),
            check=True,
        )

    size = (128, 48) if review_set else (100, 34)
    async with app.run_test(size=size) as pilot:
        targets = app.query_one("#targets", ListView)
        async with asyncio.timeout(10):
            while not targets.children or not targets.has_focus:
                await pilot.pause(0.02)
        await pilot.press("down", "enter")
        async with asyncio.timeout(10):
            while app.selected_target is None:
                await pilot.pause(0.02)
        target = app.selected_target
        shown_manifest = Path(target.manifest_path).relative_to(Path(__file__).resolve().parents[1])
        app.query_one("#selection", Static).update(f"{target.id} — {shown_manifest.as_posix()}")
        await pilot.pause()
        capture("01-targets.png")
        await pilot.press("m")
        modules = app.screen
        if not isinstance(modules, ModulesScreen):
            raise RuntimeError("Could not open Modules")
        async with asyncio.timeout(10):
            while modules.record is None:
                await pilot.pause(0.02)
        await pilot.resize_terminal(size[0], 62)
        await pilot.pause()
        capture("02-modules.png")
        await pilot.resize_terminal(*size)
        await pilot.press("escape", "p")
        if not isinstance(app.screen, PlanScreen):
            raise RuntimeError("Could not open the plan")
        capture("03-run.png")
        if review_set:
            await pilot.press("d")
            if not isinstance(app.screen_stack[-1], PlanConfigurationScreen):
                raise RuntimeError("Could not open plan configuration")
            capture("10-plan-configuration.png")
            await pilot.press("escape", "escape", "r")
            setup = app.screen_stack[-1]
            if not isinstance(setup, RunScreen):
                raise RuntimeError("Could not open run setup")
            async with asyncio.timeout(10):
                while not setup.ready:
                    await pilot.pause(0.02)
            # Keep the revision and the full comparison form in the same viewport.
            await pilot.resize_terminal(size[0], 76)
            setup.query_one("#run-repo", Input).value = "."
            revision = setup.query_one("#run-head", Input)
            revision.value = "b" * 40
            revision.cursor_position = 0
            comparison = setup.query_one("#run-comparison", Collapsible)
            comparison.collapsed = False
            baseline = setup.query_one("#run-baseline-file", Input)
            baseline.cursor_blink = False
            baseline.focus(scroll_visible=False)
            await pilot.pause()
            await pilot.wait_for_scheduled_animations()
            viewport = setup.query_one("#run-content", VerticalScroll)
            viewport.scroll_home(animate=False, immediate=True)
            async with asyncio.timeout(10):
                while not (
                    baseline.has_focus
                    and viewport.content_region.contains_region(revision.region)
                    and viewport.content_region.contains_region(comparison.region)
                ):
                    await pilot.pause(0.02)
            await pilot.pause()
            capture("11-comparison-inputs.png")
            await pilot.resize_terminal(*size)
            await pilot.press("escape", "h")
        else:
            await pilot.press("escape", "h")
        history = app.screen_stack[-1]
        if not isinstance(history, HistoryScreen):
            raise RuntimeError("Could not open History")
        listing = history.query_one("#history-list", ListView)
        async with asyncio.timeout(10):
            while not listing.has_focus or listing.highlighted_child is None:
                await pilot.pause(0.02)
        if review_set:
            capture("12-history.png")
        if review_set:
            if "SYNTHETIC-COMPARISON" not in history.run_ids:
                raise RuntimeError("The synthetic comparison report did not load")
            await pilot.press("down", "b", "up", "c")
            if not isinstance(app.screen_stack[-1], ComparisonScreen):
                raise RuntimeError("Could not compare the synthetic reports")
            capture("13-compare.png")
            await pilot.press("d")
            if not isinstance(app.screen_stack[-1], ComparisonChangesScreen):
                raise RuntimeError("Could not open comparison details")
            capture("14-compare-changes.png")
            await pilot.press("escape", "f")
            if not isinstance(app.screen_stack[-1], FindingCountsScreen):
                raise RuntimeError("Could not open comparison counts")
            capture("15-compare-counts.png")
            await pilot.press("escape", "escape")
        await pilot.press("enter")
        results = app.screen_stack[-1]
        if not isinstance(results, ResultsScreen):
            raise RuntimeError("Could not open the synthetic run")
        findings = results.query_one("#findings-list", ListView)
        async with asyncio.timeout(10):
            while findings.highlighted_child is None or not findings.has_focus:
                await pilot.pause(0.02)
        capture("04-findings.png")
        await pilot.press("enter")
        if not isinstance(app.screen_stack[-1], FindingScreen):
            raise RuntimeError("Could not open a finding")
        capture("05-finding-detail.png")
        if review_set:
            await pilot.press("e")
            if not isinstance(app.screen_stack[-1], ExportScreen):
                raise RuntimeError("Could not open the report export")
            await pilot.click("#export-preview")
            async with asyncio.timeout(10):
                while not isinstance(app.screen_stack[-1], ReportPreviewScreen):
                    await pilot.pause(0.02)
            await pilot.pause()
            capture("06-export-preview.png")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    history_mode = parser.add_mutually_exclusive_group()
    history_mode.add_argument(
        "--history-pages", action="store_true", help="seed additional synthetic history runs"
    )
    parser.add_argument("--compare", action="store_true", help="seed an earlier synthetic run")
    parser.add_argument("--screenshots", type=Path, metavar="DIR", help="export the demo gallery")
    history_mode.add_argument(
        "--review-set", action="store_true", help="include all visual review screens"
    )
    args = parser.parse_args()
    if args.review_set and args.screenshots is None:
        parser.error("--review-set requires --screenshots")
    rasterizer = shutil.which("rsvg-convert")
    if args.screenshots is not None and rasterizer is None:
        parser.error("--screenshots requires rsvg-convert")
    manifest_path = Path(__file__).parent / "targets/demo/sarasec.yaml"
    manifest_path = manifest_path.resolve()
    loaded = load_manifest(manifest_path)
    timestamp = "2026-01-01T12:00:00+00:00"
    finding = Finding(
        finding_id="synthetic-demo-finding",
        fingerprint="0" * 64,
        category="quality",
        rule_id="DEMO-001",
        engine="synthetic-demo",
        engine_version="1.0",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        path="sample/example.py",
        span=Span(line_start=12),
        symbol=None,
        message="Synthetic example: review this authorization check.",
        evidence_ref=None,
        evidence_excerpt="Example evidence; no real source code was scanned.",
        remediation_guidance="Verify the permission check and add a regression test.",
        first_seen=timestamp,
        last_seen=timestamp,
        verification_status=VerificationStatus.UNVERIFIED,
        provenance=(),
    )
    existing = finding.model_copy(
        update={
            "finding_id": "synthetic-demo-finding-2",
            "fingerprint": "1" * 64,
            "severity": Severity.LOW,
            "rule_id": "DEMO-002",
            "path": "sample/config.py",
            "message": "Synthetic example: validate this configuration value.",
        }
    )
    regressed = finding.model_copy(
        update={
            "finding_id": "synthetic-demo-finding-3",
            "fingerprint": "2" * 64,
            "severity": Severity.MEDIUM,
            "rule_id": "DEMO-003",
            "path": "sample/validation.py",
            "message": "Synthetic example: validate this request field.",
        }
    )
    modules = (
        ModuleResult(
            key="quality.example",
            status=ModuleStatus.FINDINGS,
            mode="gate",
            engine="synthetic-demo",
            engine_version="1.0",
            coverage=Coverage(analyzed=3, unit="synthetic files"),
            findings=(finding, regressed, existing),
        ),
        ModuleResult(
            key="security.example",
            status=ModuleStatus.INCOMPLETE,
            mode="gate",
            reason="Synthetic example: scanner unavailable",
        ),
    )
    record = RunRecord(
        run_id="SYNTHETIC-DEMO",
        target_id=loaded.manifest.target.id,
        repository=loaded.manifest.target.repository,
        head_sha="b" * 40,
        base_sha="a" * 40,
        context="local",
        profile="standard",
        status=RunStatus.INCOMPLETE,
        plan_digest="synthetic",
        manifest_digest=loaded.digest,
        policy_digest=None,
        ruleset_digest=None,
        scanner_versions={"synthetic-demo": "1.0"},
        started_at=timestamp,
        finished_at=timestamp,
        limits_used={},
        modules=modules,
        report_digest="synthetic",
    )
    earlier = (datetime.fromisoformat(timestamp) - timedelta(days=1)).isoformat()
    first = modules[0].model_copy(
        update={"findings": (existing, regressed.model_copy(update={"severity": Severity.LOW}))}
    )
    reference = record.model_copy(
        update={
            "run_id": "SYNTHETIC-REFERENCE",
            "base_sha": None,
            "head_sha": record.base_sha,
            "started_at": earlier,
            "finished_at": earlier,
            "modules": (first,),
        }
    )
    record = evaluate(
        record,
        loaded.manifest,
        baseline=reference,
        baseline_source="synthetic reference",
        today=datetime.fromisoformat(timestamp).date(),
    )
    with tempfile.TemporaryDirectory(prefix="sarasec-tui-demo-") as directory:
        store = Store(Path(directory))
        store.register_target(record.target_id, record.repository, manifest_path, loaded.digest)
        store.save_run(record)
        if args.compare or args.review_set:
            comparison_findings = tuple(
                finding.model_copy(update={"engine_version": "0.9"}) for finding in first.findings
            )
            comparison_module = first.model_copy(
                update={"engine_version": "0.9", "findings": comparison_findings}
            )
            comparison = reference.model_copy(
                update={
                    "run_id": "SYNTHETIC-COMPARISON",
                    "modules": (comparison_module,),
                    "scanner_versions": {"synthetic-demo": "0.9"},
                }
            )
            store.save_run(
                evaluate(comparison, loaded.manifest, today=datetime.fromisoformat(earlier).date())
            )
        if args.history_pages:
            original = datetime.fromisoformat(timestamp)
            for index in range(1, 25):
                instant = (original - timedelta(minutes=index)).isoformat()
                store.save_run(
                    record.model_copy(
                        update={
                            "run_id": f"SYNTHETIC-DEMO-{index:02d}",
                            "started_at": instant,
                            "finished_at": instant,
                        }
                    )
                )
        app = WorkbenchApp(RegistryTargetSource(store))
        if args.screenshots is not None:
            assert rasterizer is not None
            asyncio.run(
                capture_screenshots(app, args.screenshots, rasterizer, review_set=args.review_set)
            )
        else:
            app.run()


if __name__ == "__main__":
    main()
