from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from sarasec.cli import app as cli
from sarasec.cli.app import app
from sarasec.core.adapter import AdapterContext, AdapterResult
from sarasec.core.store import Store
from sarasec.findings.models import (
    Confidence,
    Coverage,
    RawFinding,
    RunRecord,
    Severity,
    Span,
)

runner = CliRunner()
BASE = "b" * 40
HEAD = "a" * 40


class Scanner:
    """A ruff stand-in whose findings the test sets."""

    key = "quality.ruff"
    capability_version = "1"
    advisory = False
    findings: tuple[str, ...] = ()
    version = "1.0"
    path = "src/a.py"

    def run(self, ctx: AdapterContext) -> AdapterResult:
        raw = tuple(
            RawFinding(
                rule_id=name,
                category="lint",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                path=self.path,
                message=f"problem {name}",
                span=Span(line_start=1),
                context=name,
            )
            for name in self.findings
        )
        return AdapterResult(findings=raw, coverage=Coverage(analyzed=4), tool_version=self.version)


@pytest.fixture
def scan(monkeypatch: pytest.MonkeyPatch) -> type[Scanner]:
    scanner = type("S", (Scanner,), {"findings": (), "version": "1.0", "path": "src/a.py"})
    monkeypatch.setattr(cli, "default_adapters", lambda: {"quality.ruff": scanner()})
    return scanner


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "a.py").write_text("x = 1\n")
    return r


@pytest.fixture
def manifest(tmp_path: Path) -> Path:
    data = {
        "schema_version": 1,
        "target": {"id": "t1", "repository": "o/r", "languages": ["python"]},
        "execution": {"default_profile": "only"},
        "profiles": {"only": ["quality.ruff"]},
        "checks": {"quality": {"ruff": {"mode": "gate"}}},
    }
    path = tmp_path / "m.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def invoke(manifest: Path, repo: Path, *extra: str):  # type: ignore[no-untyped-def]
    return runner.invoke(
        app, ["run", "--manifest", str(manifest), "--repo", str(repo), "--json", *extra]
    )


def export(tmp_path: Path, output: str, name: str = "base.json") -> Path:
    path = tmp_path / name
    path.write_text(output, encoding="utf-8")
    return path


def test_gate_findings_without_a_baseline_exit_2(scan, manifest: Path, repo: Path) -> None:  # type: ignore[no-untyped-def]
    scan.findings = ("E1",)
    result = invoke(manifest, repo)
    assert result.exit_code == 2
    assert RunRecord.model_validate_json(result.output).status.value == "incomplete"


def test_a_clean_run_exits_0(scan, manifest: Path, repo: Path) -> None:  # type: ignore[no-untyped-def]
    assert invoke(manifest, repo).exit_code == 0


def test_new_findings_against_a_baseline_exit_1_and_existing_debt_exits_0(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    scan.findings = ("E1",)
    base = export(tmp_path, invoke(manifest, repo, "--head", BASE).output)

    same = invoke(manifest, repo, "--baseline", str(base), "--base", BASE, "--head", HEAD)
    assert same.exit_code == 0, same.output

    scan.findings = ("E1", "E2")
    worse = invoke(manifest, repo, "--baseline", str(base), "--base", BASE, "--head", HEAD)
    assert worse.exit_code == 1
    verdict = RunRecord.model_validate_json(worse.output).verdict
    assert verdict and [b.rule_id for b in verdict.blocking] == ["E2"]


def test_a_stored_run_id_can_be_the_baseline(scan, manifest: Path, repo: Path) -> None:  # type: ignore[no-untyped-def]
    scan.findings = ("E1",)
    first = RunRecord.model_validate_json(invoke(manifest, repo, "--head", BASE).output)
    again = invoke(manifest, repo, "--baseline", first.run_id, "--base", BASE, "--head", HEAD)
    assert again.exit_code == 0, again.output
    assert RunRecord.model_validate_json(again.output).verdict.baseline.source == (  # type: ignore[union-attr]
        f"run {first.run_id}"
    )


def test_a_baseline_for_another_revision_is_not_used(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    scan.findings = ("E1",)
    base = export(tmp_path, invoke(manifest, repo, "--head", "c" * 40).output)
    result = invoke(manifest, repo, "--baseline", str(base), "--base", BASE, "--head", HEAD)
    assert result.exit_code == 2
    verdict = RunRecord.model_validate_json(result.output).verdict
    assert verdict and verdict.baseline.state == "unusable"


def test_a_tool_upgrade_between_base_and_head_is_incomplete(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    scan.findings = ("E1",)
    base = export(tmp_path, invoke(manifest, repo, "--head", BASE).output)
    scan.version = "2.0"
    result = invoke(manifest, repo, "--baseline", str(base), "--base", BASE, "--head", HEAD)
    assert result.exit_code == 2
    assert "engine version changed" in result.output


def test_a_rename_list_keeps_debt_attached_to_the_moved_file(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    scan.findings = ("E1",)
    base = export(tmp_path, invoke(manifest, repo, "--head", BASE).output)
    scan.path = "src/moved.py"
    args = ("--baseline", str(base), "--base", BASE, "--head", HEAD)
    assert invoke(manifest, repo, *args).exit_code == 1
    names = export(tmp_path, "R100\tsrc/a.py\tsrc/moved.py\n", "renames.txt")
    assert invoke(manifest, repo, *args, "--renames", str(names)).exit_code == 0


@pytest.mark.parametrize("content", ["", "{}", "not json"])
def test_a_corrupt_baseline_stops_the_command_with_exit_3(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path, content: str
) -> None:
    result = invoke(manifest, repo, "--baseline", str(export(tmp_path, content)))
    assert result.exit_code == 3 and "not a sarasec run report" in result.output


def test_an_edited_baseline_stops_the_command_with_exit_3(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    scan.findings = ("E1",)
    text = invoke(manifest, repo, "--head", BASE).output.replace("problem E1", "problem ok")
    result = invoke(manifest, repo, "--baseline", str(export(tmp_path, text)))
    assert result.exit_code == 3 and "report digest" in result.output


def test_an_unknown_baseline_or_rename_file_exits_3(scan, manifest: Path, repo: Path) -> None:  # type: ignore[no-untyped-def]
    assert invoke(manifest, repo, "--baseline", "nope").exit_code == 3
    assert invoke(manifest, repo, "--renames", "missing.txt").exit_code == 3


def test_the_stored_report_carries_the_verdict_and_relations(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    scan.findings = ("E1",)
    base = export(tmp_path, invoke(manifest, repo, "--head", BASE).output)
    run = RunRecord.model_validate_json(
        invoke(manifest, repo, "--baseline", str(base), "--base", BASE, "--head", HEAD).output
    )
    stored = Store().get_run(run.run_id)
    assert stored == run and stored.verdict is not None
    assert [f.baseline_relation.value for f in stored.findings] == ["existing"]


def test_the_human_report_names_what_blocks(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    base = export(tmp_path, invoke(manifest, repo, "--head", BASE).output)
    scan.findings = ("E9",)
    result = runner.invoke(
        app,
        ["run", "--manifest", str(manifest), "--repo", str(repo), "--baseline", str(base)]
        + ["--base", BASE],
    )
    assert result.exit_code == 1
    assert "BLOCKS quality.ruff E9 src/a.py" in result.output


def test_a_baseline_for_another_target_stops_before_any_run_is_recorded(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    foreign = tmp_path / "foreign.yaml"
    data = yaml.safe_load(manifest.read_text())
    data["target"]["id"] = "other"
    foreign.write_text(yaml.safe_dump(data), encoding="utf-8")
    base = export(tmp_path, invoke(foreign, repo, "--head", BASE).output)
    before = len(Store().list_runs())
    result = invoke(manifest, repo, "--baseline", str(base), "--base", BASE)
    assert result.exit_code == 3 and "not o/r / t1" in result.output
    assert len(Store().list_runs()) == before
