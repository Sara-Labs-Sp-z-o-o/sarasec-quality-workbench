from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from sarasec.cli.app import app

runner = CliRunner()


def test_version() -> None:
    assert runner.invoke(app, ["version"]).exit_code == 0


def test_validate_manifest(demo_manifest: Path) -> None:
    r = runner.invoke(app, ["config", "validate", "--manifest", str(demo_manifest)])
    assert r.exit_code == 0 and "demo-app" in r.output


def test_invalid_config_exits_3(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema_version: 1\nextra: 1\n", encoding="utf-8")
    r = runner.invoke(app, ["config", "validate", "--manifest", str(bad)])
    assert r.exit_code == 3


def test_register_list_plan_roundtrip(demo_manifest: Path) -> None:
    assert runner.invoke(app, ["targets", "add", str(demo_manifest)]).exit_code == 0
    listing = runner.invoke(app, ["targets", "list", "--json"])
    assert json.loads(listing.output)[0]["id"] == "demo-app"
    a = runner.invoke(app, ["plan", "--target", "demo-app", "--profile", "fast", "--json"])
    b = runner.invoke(app, ["plan", "--target", "demo-app", "--profile", "fast", "--json"])
    assert a.exit_code == 0 and a.output == b.output
    assert json.loads(a.output)["profile"] == "fast"


def test_plan_requires_exactly_one_selector(demo_manifest: Path) -> None:
    assert runner.invoke(app, ["plan"]).exit_code == 3
    r = runner.invoke(app, ["plan", "--target", "x", "--manifest", str(demo_manifest)])
    assert r.exit_code == 3


def test_unknown_target_and_no_execution() -> None:
    assert runner.invoke(app, ["plan", "--target", "ghost"]).exit_code == 3


def test_no_dry_run_is_refused(demo_manifest: Path) -> None:
    r = runner.invoke(app, ["plan", "--manifest", str(demo_manifest), "--no-dry-run"])
    assert r.exit_code == 3


def test_modules_lists_everything() -> None:
    r = runner.invoke(app, ["config", "modules"])
    assert "security.dast" in r.output and "signals.posthog" in r.output
