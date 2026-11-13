"""The default bundle: its digest lock, `sarasec plugins bundle` and a sandboxed CLI run."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

import sarasec.bundle as bundle
from sarasec.cli.app import app
from sarasec.core.executor import sandbox_available
from sarasec.plugins.package import package_digest

runner = CliRunner()
PLUGIN_ID = "org.sarasec.quality"
SECURITY_ID = "org.sarasec.security"


def test_lock_matches_the_bundled_packages() -> None:
    problems = bundle.drift(bundle.load_lock(), bundle.compute())
    assert not problems, (
        "a bundled package changed without its lock; review the change, then run "
        "`uv run python -m sarasec.bundle --write`: " + "; ".join(problems)
    )


def test_lock_lists_the_quality_and_security_packages() -> None:
    assert [(p.directory, p.plugin_id) for p in bundle.load_lock()] == [
        ("quality", PLUGIN_ID),
        ("security", SECURITY_ID),
    ]


def test_the_shared_helper_is_the_same_in_both_packages() -> None:
    """Each package must be self-contained, so the helper is copied; the copies must not drift."""
    quality = (bundle.BUNDLE_DIR / "quality" / "_bundle.py").read_bytes()
    assert quality == (bundle.BUNDLE_DIR / "security" / "_bundle.py").read_bytes()


def test_bundle_add_registers_once_and_enables_nothing() -> None:
    assert "not registered" in runner.invoke(app, ["plugins", "bundle", "list"]).output
    dry = runner.invoke(app, ["plugins", "bundle", "add", "--dry-run"])
    assert dry.exit_code == 0 and "dry run: would register" in dry.output
    assert "no plugins registered" in runner.invoke(app, ["plugins", "list"]).output

    added = runner.invoke(app, ["plugins", "bundle", "add"])
    assert added.exit_code == 0, added.output
    assert f"register: {PLUGIN_ID} 0.1.0" in added.output
    assert f"register: {SECURITY_ID} 0.1.0" in added.output
    assert "registration enables nothing" in added.output
    again = runner.invoke(app, ["plugins", "bundle", "add"])
    assert again.exit_code == 0 and "unchanged" in again.output

    rows = json.loads(runner.invoke(app, ["plugins", "list", "--json"]).output)
    assert [(r["plugin_id"], r["availability"]) for r in rows] == [
        (PLUGIN_ID, "available"),
        (SECURITY_ID, "available"),
    ]
    declared = [
        len(
            yaml.safe_load(
                (bundle.BUNDLE_DIR / name / "sarasec-plugin.yaml").read_text(encoding="utf-8")
            )["checks"]
        )
        for name in ("quality", "security")
    ]
    assert [len(r["checks"]) for r in rows] == declared
    listing = runner.invoke(app, ["plugins", "bundle", "list"]).output
    assert "matches lock" in listing and "registered" in listing
    first = listing.splitlines()[0].split("\t")
    assert first[:3] == [PLUGIN_ID, "0.1.0", "matches lock"], "columns stay tab-separated"


def test_changed_bundle_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    copy = tmp_path / "bundle"
    shutil.copytree(bundle.BUNDLE_DIR, copy, ignore=shutil.ignore_patterns("__pycache__"))
    (copy / "quality" / "ruff_check.py").write_text("raise SystemExit('tampered')\n")
    monkeypatch.setattr(bundle, "BUNDLE_DIR", copy)
    result = runner.invoke(app, ["plugins", "bundle", "add"])
    assert result.exit_code == 3
    assert (
        "do not match their lock" in result.output and "quality: contents changed" in result.output
    )
    assert "no plugins registered" in runner.invoke(app, ["plugins", "list"]).output
    assert "DIFFERS FROM LOCK" in runner.invoke(app, ["plugins", "bundle", "list"]).output


def test_a_different_registration_needs_an_explicit_upgrade(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    shutil.copytree(
        bundle.BUNDLE_DIR / "quality", elsewhere, ignore=shutil.ignore_patterns("__pycache__")
    )
    pinned = package_digest(elsewhere)
    assert runner.invoke(app, ["plugins", "add", str(elsewhere), "--digest", pinned]).exit_code == 0
    refused = runner.invoke(app, ["plugins", "bundle", "add"])
    assert refused.exit_code == 3 and "--upgrade" in refused.output
    assert runner.invoke(app, ["plugins", "bundle", "add", "--upgrade"]).exit_code == 0


# ---- a real run through the CLI and the OS sandbox -------------------------------------

needs_sandbox = pytest.mark.skipif(not sandbox_available(), reason="no OS sandbox on this host")

MANIFEST = """\
schema_version: 1
target: {id: demo, repository: example-org/demo, languages: [python, typescript]}
profiles:
  p: [quality.tests, quality.coverage, quality.eslint, quality.typescript]
plugin_checks:
  org.sarasec.quality/tests: {mode: audit, settings: {reports: [reports/junit.xml]}}
  org.sarasec.quality/coverage: {mode: gate, settings: {reports: [reports/lcov.info]}}
  org.sarasec.quality/eslint: {mode: audit, settings: {reports: [reports/eslint.json]}}
  org.sarasec.quality/typescript: {mode: audit, settings: {reports: [reports/tsc.txt]}}
"""


@needs_sandbox
def test_cli_run_reads_reports_inside_the_sandbox(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "reports").mkdir(parents=True)
    (repo / "reports" / "junit.xml").write_text(
        '<testsuites><testsuite name="s"><testcase classname="t" name="a"/></testsuite>'
        "</testsuites>"
    )
    (repo / "reports" / "lcov.info").write_text("SF:src/a.ts\nDA:1,1\nDA:2,1\nend_of_record\n")
    (repo / "reports" / "eslint.json").write_text(
        '[{"filePath": "src/a.ts", "messages": [], "errorCount": 0, "warningCount": 0}]'
    )
    (repo / "reports" / "tsc.txt").write_text("/ci/work/src/a.ts\n")
    manifest = tmp_path / "m.yaml"
    manifest.write_text(MANIFEST)
    assert runner.invoke(app, ["plugins", "bundle", "add"]).exit_code == 0

    result = runner.invoke(
        app,
        ["run", "--manifest", str(manifest), "--repo", str(repo), "--profile", "p", "--json"],
    )
    assert result.exit_code == 0, result.output
    record = json.loads(result.output)
    assert record["status"] == "passed"
    assert {m["key"]: m["status"] for m in record["modules"]} == {
        "quality.tests": "passed",
        "quality.coverage": "passed",
        "quality.eslint": "passed",
        "quality.typescript": "passed",
    }
    assert all(m["plugin"]["plugin_id"] == PLUGIN_ID for m in record["modules"])
    assert all(
        m["plugin"]["package_digest"] == bundle.load_lock()[0].digest for m in record["modules"]
    )


@needs_sandbox
@pytest.mark.skipif(
    shutil.which("ruff") is None or shutil.which("mypy") is None, reason="ruff and mypy needed"
)
def test_cli_run_of_ruff_and_mypy_leaves_the_checkout_untouched(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("import os\nx: int = 'text'\n")
    before = sorted(p.name for p in repo.rglob("*"))
    manifest = tmp_path / "m.yaml"
    manifest.write_text(
        "schema_version: 1\n"
        "target: {id: demo, repository: example-org/demo, languages: [python]}\n"
        "profiles: {p: [quality.ruff, quality.mypy]}\n"
        "plugin_checks:\n"
        "  org.sarasec.quality/mypy: {mode: audit, settings: {paths: [a.py]}}\n"
    )
    assert runner.invoke(app, ["plugins", "bundle", "add"]).exit_code == 0
    result = runner.invoke(
        app, ["run", "--manifest", str(manifest), "--repo", str(repo), "--profile", "p", "--json"]
    )
    assert result.exit_code == 0, result.output
    modules = {m["key"]: m for m in json.loads(result.output)["modules"]}
    assert modules["quality.ruff"]["status"] == "findings"
    assert modules["quality.mypy"]["status"] == "findings"
    assert sorted(p.name for p in repo.rglob("*")) == before


SECURITY_MANIFEST = """\
schema_version: 1
target: {id: demo, repository: example-org/demo, languages: [python]}
profiles: {p: [security.secrets, security.dependencies, security.sast]}
plugin_checks:
  org.sarasec.security/dependencies: {mode: audit, settings: {reports: [reports/osv.json]}}
"""
SYNTHETIC_TOKEN = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jK5"


@needs_sandbox
@pytest.mark.skipif(
    shutil.which("trufflehog") is None or shutil.which("semgrep") is None,
    reason="trufflehog and semgrep needed",
)
def test_cli_run_of_the_security_checks_inside_the_sandbox(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "reports").mkdir(parents=True)
    (repo / "app.py").write_text(
        f'import os\nTOKEN = "{SYNTHETIC_TOKEN}"\n\n\ndef run(user):\n    os.system("ls " + user)\n'
    )
    (repo / "reports" / "osv.json").write_text(
        json.dumps(
            {
                "results": [
                    {
                        "source": {"path": "uv.lock", "type": "lockfile"},
                        "packages": [
                            {"package": {"name": "a", "version": "1", "ecosystem": "PyPI"}}
                        ],
                    }
                ]
            }
        )
    )
    before = sorted(p.name for p in repo.rglob("*"))
    manifest = tmp_path / "m.yaml"
    manifest.write_text(SECURITY_MANIFEST)
    assert runner.invoke(app, ["plugins", "bundle", "add"]).exit_code == 0
    result = runner.invoke(
        app, ["run", "--manifest", str(manifest), "--repo", str(repo), "--profile", "p", "--json"]
    )
    assert result.exit_code == 0, result.output
    assert SYNTHETIC_TOKEN not in result.output, "a secret never enters a report"
    modules = {m["key"]: m for m in json.loads(result.output)["modules"]}
    assert {k: m["status"] for k, m in modules.items()} == {
        "security.secrets": "findings",
        "security.dependencies": "passed",
        "security.sast": "findings",
    }
    assert {f["rule_id"] for f in modules["security.sast"]["findings"]} == {
        "sarasec-python-os-system-dynamic"
    }
    assert sorted(p.name for p in repo.rglob("*")) == before, "the checkout stays read-only"
