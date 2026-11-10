from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from sarasec.cli.app import app
from sarasec.plugins import conformance
from sarasec.plugins.package import package_digest

runner = CliRunner()


def _pkg(tmp_path: Path) -> Path:
    pkg = tmp_path / "sample"
    shutil.copytree(conformance.sample_plugin(), pkg)
    return pkg


def test_validate_and_digest(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path)
    r = runner.invoke(app, ["plugins", "validate", str(pkg)])
    assert r.exit_code == 0, r.output
    assert "org.example.sample/review" in r.output
    assert "requests=network (not granted by registration)" in r.output
    r = runner.invoke(app, ["plugins", "digest", str(pkg)])
    assert r.exit_code == 0 and r.output.strip() == package_digest(pkg)


def test_add_dry_run_list_show_remove(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path)
    digest = package_digest(pkg)
    r = runner.invoke(app, ["plugins", "add", str(pkg), "--digest", digest, "--dry-run"])
    assert r.exit_code == 0 and "dry run: would register" in r.output
    assert "no plugins registered" in runner.invoke(app, ["plugins", "list"]).output

    r = runner.invoke(app, ["plugins", "add", str(pkg), "--digest", digest])
    assert r.exit_code == 0 and "register: org.example.sample 1.0.0" in r.output
    rows = json.loads(runner.invoke(app, ["plugins", "list", "--json"]).output)
    assert rows[0]["plugin_id"] == "org.example.sample"
    assert rows[0]["availability"] == "available"

    r = runner.invoke(app, ["plugins", "show", "org.example.sample"])
    assert r.exit_code == 0 and "register" in r.output and digest in r.output

    assert runner.invoke(app, ["plugins", "remove", "org.example.sample"]).exit_code == 0
    assert runner.invoke(app, ["plugins", "remove", "org.example.sample"]).exit_code == 3


def test_wrong_digest_exits_3(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path)
    r = runner.invoke(app, ["plugins", "add", str(pkg), "--digest", "sha256:" + "a" * 64])
    assert r.exit_code == 3
    assert "does not match the pinned digest" in r.output


def test_config_validation(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path)
    runner.invoke(app, ["plugins", "add", str(pkg), "--digest", package_digest(pkg)])
    good = tmp_path / "good.yaml"
    good.write_text("max_line_length: 88\n")
    r = runner.invoke(
        app, ["plugins", "config", "org.example.sample/lint", "--settings", str(good), "--json"]
    )
    assert r.exit_code == 0, r.output
    body = json.loads(r.output)
    assert body["values"]["max_line_length"] == 88 and len(body["digest"]) == 64
    bad = tmp_path / "bad.yaml"
    bad.write_text("max_line_length: 5\nshell: 'rm -rf /'\n")
    r = runner.invoke(app, ["plugins", "config", "org.example.sample/lint", "--settings", str(bad)])
    assert r.exit_code == 3
    assert "shell: unknown setting" in r.output and "outside [40, 400]" in r.output
    r = runner.invoke(app, ["plugins", "config", "org.example.nope/lint"])
    assert r.exit_code == 3


def test_schema_command_prints_the_published_schema() -> None:
    r = runner.invoke(app, ["plugins", "schema"])
    assert r.exit_code == 0
    assert json.loads(r.output)["title"] == "PluginDescriptor"
