"""Open the TUI with an isolated, explicitly synthetic saved run for visual review."""

from __future__ import annotations

import argparse
import asyncio
import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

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
from sarasec.tui.findings import FindingScreen, HistoryScreen, ResultsScreen
from sarasec.tui.models import RegistryTargetSource
from sarasec.tui.modules import ModulesScreen
from sarasec.tui.plan import PlanScreen


async def capture_screenshots(app: WorkbenchApp, output: Path, rasterizer: str) -> None:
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

    async with app.run_test(size=(128, 48)) as pilot:
        await pilot.press("down", "enter", "m")
        if not isinstance(app.screen, ModulesScreen):
            raise RuntimeError("Could not open Modules")
        capture("02-modules.png")
        await pilot.press("escape", "p")
        if not isinstance(app.screen, PlanScreen):
            raise RuntimeError("Could not open the plan")
        capture("03-run.png")
        await pilot.press("escape", "h")
        if not isinstance(app.screen, HistoryScreen):
            raise RuntimeError("Could not open History")
        await pilot.press("enter")
        if not isinstance(app.screen, ResultsScreen):
            raise RuntimeError("Could not open the synthetic run")
        capture("04-findings.png")
        await pilot.press("enter")
        if not isinstance(app.screen, FindingScreen):
            raise RuntimeError("Could not open a finding")
        capture("05-finding-detail.png")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--history-pages", action="store_true", help="seed additional synthetic history runs"
    )
    parser.add_argument("--compare", action="store_true", help="seed an earlier synthetic run")
    parser.add_argument("--screenshots", type=Path, metavar="DIR", help="export the demo gallery")
    args = parser.parse_args()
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
        if args.compare:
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
            asyncio.run(capture_screenshots(app, args.screenshots, rasterizer))
        else:
            app.run()


if __name__ == "__main__":
    main()
