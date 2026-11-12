from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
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
    listing = runner.invoke(app, ["plugins", "list"]).output.rstrip("\n")
    assert listing == "org.example.sample\t1.0.0\tavailable\tchecks=3", "columns stay tab-separated"
    assert "\ufffd" not in listing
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


def _retitle(pkg: Path, title: str) -> None:
    path = pkg / "sarasec-plugin.yaml"
    lines = path.read_text().splitlines()
    lines = [f"title: {title}" if line.startswith("title:") else line for line in lines]
    path.write_text("\n".join(lines) + "\n")


def test_untrusted_descriptor_text_is_not_printed_raw(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path)
    _retitle(pkg, '"Evil\\x1b[2J\\x1b]0;pwned\\x07 \\u202eplugin"')
    r = runner.invoke(app, ["plugins", "validate", str(pkg)])
    assert r.exit_code == 0, r.output
    assert "Evil" in r.output
    assert not any(c in r.output for c in "\x1b\x07\u202e"), repr(r.output)
    digest = package_digest(pkg)
    r = runner.invoke(app, ["plugins", "add", str(pkg), "--digest", digest])
    assert r.exit_code == 0 and "\x1b" not in r.output
    shown = runner.invoke(app, ["plugins", "show", "org.example.sample"])
    assert "\x1b" not in shown.output


def test_error_output_is_sanitized(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path)
    (pkg / "sarasec-plugin.yaml").write_text('schema_version: 1\nplugin_id: "a\\x1b[31mb"\n')
    r = runner.invoke(app, ["plugins", "validate", str(pkg)])
    assert r.exit_code == 3
    assert "\x1b" not in r.output


@pytest.mark.parametrize("content", ["false\n", "0\n", "[]\n", "''\n", "- a\n", "text\n"])
def test_non_mapping_settings_are_rejected(tmp_path: Path, content: str) -> None:
    pkg = _pkg(tmp_path)
    runner.invoke(app, ["plugins", "add", str(pkg), "--digest", package_digest(pkg)])
    settings = tmp_path / "s.yaml"
    settings.write_text(content)
    r = runner.invoke(
        app, ["plugins", "config", "org.example.sample/lint", "--settings", str(settings)]
    )
    assert r.exit_code == 3 and "settings must be a YAML mapping" in r.output


@pytest.mark.parametrize("content", ["", "# nothing here\n", "{}\n"])
def test_empty_settings_mean_defaults(tmp_path: Path, content: str) -> None:
    pkg = _pkg(tmp_path)
    runner.invoke(app, ["plugins", "add", str(pkg), "--digest", package_digest(pkg)])
    settings = tmp_path / "s.yaml"
    settings.write_text(content)
    r = runner.invoke(
        app, ["plugins", "config", "org.example.sample/lint", "--settings", str(settings)]
    )
    assert r.exit_code == 0, r.output


def test_config_refuses_a_package_that_changed_since_registration(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path)
    runner.invoke(app, ["plugins", "add", str(pkg), "--digest", package_digest(pkg)])
    (pkg / "README.md").write_text("tampered\n")
    r = runner.invoke(app, ["plugins", "config", "org.example.sample/lint"])
    assert r.exit_code == 3
    assert "digest_mismatch" in r.output and "cannot be verified" in r.output


def test_row_keeps_its_own_tabs_but_neutralizes_hostile_field_text(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sarasec.cli.plugins import _row

    _row("id\x1b[31m", "1.0\t0", "available", note="  (a\nb\u202eevil)")
    out = capsys.readouterr().out
    assert out == "id\ufffd[31m\t1.0\ufffd0\tavailable  (a\ufffdb\ufffdevil)\n"
    assert out.count("\t") == 2, "only the separators the command wrote"
