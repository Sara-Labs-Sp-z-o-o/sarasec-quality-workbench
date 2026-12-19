from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sarasec.baseline.load import BaselineError, unusable_reason, verified
from sarasec.cli import app as cli
from sarasec.cli.app import app
from sarasec.core.adapter import AdapterContext, AdapterResult
from sarasec.findings.models import Confidence, Coverage, RawFinding, RunRecord, Severity

HEAD = "a" * 40
BASE = "b" * 40


@pytest.fixture
def manifest(tmp_path: Path) -> Path:
    path = tmp_path / "manifest.yaml"
    path.write_text(
        """\
schema_version: 1
target:
  id: demo
  repository: example/demo
  languages: [python]
execution:
  default_profile: selected
profiles:
  selected: [quality.ruff, quality.eslint, quality.mypy, security.dast]
checks:
  quality:
    ruff: {mode: gate}
    mypy: {mode: off}
  security:
    dast: {mode: audit}
integrations:
  github_feedback: {mode: "on"}
""",
        encoding="utf-8",
    )
    return path


def test_preview_preserves_the_original_profile_entry(manifest: Path) -> None:
    runner = CliRunner()
    args = ["plan", "--manifest", str(manifest), "--json"]
    full = runner.invoke(app, args)
    selected = runner.invoke(app, [*args, "--only", "quality.ruff"])
    assert full.exit_code == selected.exit_code == 0
    full_data, selected_data = json.loads(full.stdout), json.loads(selected.stdout)
    assert selected_data["profile"] == full_data["profile"] == "selected"
    assert selected_data["manifest_digest"] == full_data["manifest_digest"]
    assert selected_data["plan_digest"] != full_data["plan_digest"]
    assert "only" not in full_data
    assert selected_data["only"] == "quality.ruff"
    assert selected_data["modules"] == [
        e for e in full_data["modules"] if e["key"] == "quality.ruff"
    ]


@pytest.mark.parametrize("command", ["plan", "run"])
@pytest.mark.parametrize("key", ["quality.coverage", "quality.*"])
def test_selection_rejects_keys_outside_the_profile(command: str, key: str, manifest: Path) -> None:
    result = CliRunner().invoke(app, [command, "--manifest", str(manifest), "--only", key])
    assert result.exit_code == 3
    assert "is not in profile" in result.stderr


@pytest.mark.parametrize("key", ["quality.mypy", "security.dast"])
def test_selection_preserves_nonexecution_status(key: str, manifest: Path, tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app, ["run", "--manifest", str(manifest), "--repo", str(tmp_path), "--only", key, "--json"]
    )
    assert result.exit_code == 2, result.output
    report = RunRecord.model_validate_json(result.stdout)
    assert report.only == key and report.limits_used["modules_run"] == 0
    assert report.module_status == {key: "disabled" if key == "quality.mypy" else "skipped"}


@pytest.mark.parametrize("blocking", [False, True])
def test_isolated_run_keeps_gate_policy_and_seals_scope(
    blocking: bool, manifest: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: list[str] = []
    feedback: list[str] = []
    report_finding = False

    class Adapter:
        capability_version = "1"
        advisory = False

        def __init__(self, key: str) -> None:
            self.key = key

        def run(self, ctx: AdapterContext) -> AdapterResult:
            called.append(ctx.entry.key)
            findings = (
                (
                    RawFinding(
                        rule_id="SYNTH001",
                        category="lint",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        path="example.py",
                        message="synthetic finding",
                    ),
                )
                if report_finding and ctx.entry.key == "quality.ruff"
                else ()
            )
            return AdapterResult(findings=findings, coverage=Coverage(analyzed=1))

    monkeypatch.setattr(
        cli,
        "default_adapters",
        lambda: {
            key: Adapter(key)
            for key in ("quality.ruff", "quality.eslint", "quality.mypy", "security.dast")
        },
    )
    monkeypatch.setattr(cli, "_publish_github_summary", lambda _: feedback.append("summary"))
    monkeypatch.setattr(cli, "publish_annotations", lambda *_: feedback.append("annotations"))
    runner = CliRunner()
    repo = tmp_path / "target"
    repo.mkdir()
    args = ["run", "--manifest", str(manifest), "--repo", str(repo), "--json"]
    baseline = runner.invoke(app, [*args, "--head", BASE])
    assert baseline.exit_code == 0, baseline.output
    assert called == ["quality.ruff", "quality.eslint"]
    assert feedback == ["summary", "annotations"]
    baseline_id = json.loads(baseline.stdout)["run_id"]
    called.clear()
    feedback.clear()
    report_finding = blocking
    result = runner.invoke(
        app,
        [
            *args,
            "--only",
            "quality.ruff",
            "--head",
            HEAD,
            "--base",
            BASE,
            "--baseline",
            baseline_id,
        ],
    )
    assert result.exit_code == (1 if blocking else 2), result.output
    assert called == ["quality.ruff"]
    assert feedback == []
    record = verified(RunRecord.model_validate_json(result.stdout))
    assert record.only == "quality.ruff"
    assert record.module_status == {"quality.ruff": "findings" if blocking else "passed"}
    assert record.verdict is not None
    assert bool(record.verdict.blocking) == blocking
    assert any(
        "diagnostic scope: only quality.ruff" in reason for reason in record.verdict.incomplete
    )
    shown = runner.invoke(app, ["runs", "show", record.run_id, "--json"])
    assert shown.exit_code == 0
    assert RunRecord.model_validate_json(shown.stdout) == record
    with pytest.raises(BaselineError, match="identity does not match"):
        verified(record.model_copy(update={"only": None}))
    assert unusable_reason(record, record.model_copy(update={"base_sha": HEAD})) == (
        "a single-check diagnostic report cannot serve as a baseline"
    )
