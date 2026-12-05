"""The default bundle: its digest lock, `sarasec plugins bundle` and a sandboxed CLI run."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import sysconfig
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
# The autouse state fixture clears CI markers before tests exercise the local context.
_ON_GITHUB_ACTIONS = os.environ.get("GITHUB_ACTIONS") == "true"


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
  p:
    - quality.tests
    - quality.coverage
    - quality.eslint
    - quality.typescript
    - org.sarasec.quality/coverage_regression
plugin_checks:
  org.sarasec.quality/tests:
    mode: audit
    settings: {reports: [reports/junit.xml], required_suites: [s]}
  org.sarasec.quality/coverage: {mode: gate, settings: {reports: [reports/lcov.info]}}
  org.sarasec.quality/eslint: {mode: audit, settings: {reports: [reports/eslint.json]}}
  org.sarasec.quality/typescript: {mode: audit, settings: {reports: [reports/tsc.txt]}}
  org.sarasec.quality/coverage_regression:
    mode: audit
    settings: {base_report: reports/base.json, head_report: reports/head.json, max_drop_points: 10}
"""


needs_bundle_sandbox = pytest.mark.skipif(
    not (
        os.environ.get("SARASEC_WINDOWS_PROBE") if sys.platform == "win32" else sandbox_available()
    ),
    reason="requires a working OS sandbox or the Windows CI fixture",
)


@pytest.mark.skipif(
    sys.platform == "win32" and not os.environ.get("SARASEC_WINDOWS_PROBE"),
    reason="the native Windows CI pass exercises the demo in AppContainer",
)
def test_documented_offline_artifact_demo() -> None:
    if sys.platform != "win32" and not sandbox_available():
        if sys.platform == "linux" and _ON_GITHUB_ACTIONS:
            pytest.fail("the Linux quick-start demo requires a working bubblewrap sandbox")
        pytest.skip("no OS sandbox on this host")

    target = Path("examples/targets/artifact-demo").resolve()
    manifest = ["--manifest", str(target / "sarasec.yaml")]
    before = {path.name: path.read_bytes() for path in target.iterdir()}
    name = "sarasec.exe" if sys.platform == "win32" else "sarasec"
    entrypoint = Path(sysconfig.get_path("scripts")) / name
    assert entrypoint.is_file(), f"missing installed entry point: {entrypoint}"

    def invoke(*args: str) -> str:
        result = subprocess.run(
            [str(entrypoint), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            timeout=60,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        return result.stdout

    invoke("plugins", "bundle", "add")
    planned = invoke("plan", *manifest, "--profile", "fast", "--dry-run")
    assert "network denied" in planned and "adapter registered" in planned
    assert "quality.tests" in planned and "quality.coverage" not in planned

    expected_rules = {
        "fast": {"test.failed"},
        "standard": {"test.failed", "coverage.below-threshold", "coverage.branch-below-threshold"},
    }
    backend = {"win32": "appcontainer", "darwin": "sandbox-exec"}.get(sys.platform, "bubblewrap")
    run_id = ""
    for profile, rules in expected_rules.items():
        record = json.loads(
            invoke("run", *manifest, "--repo", str(target), "--profile", profile, "--json")
        )
        run_id = record["run_id"]
        assert record["profile"] == profile
        assert record["verdict"]["status"] == "passed"
        assert {module["status"] for module in record["modules"]} == {"findings"}
        assert all(
            module["sandbox"] == {"backend": backend, "network": "denied"}
            for module in record["modules"]
        )
        assert {
            item["rule_id"] for module in record["modules"] for item in module["findings"]
        } == rules

    report = invoke("export", "--run-id", run_id, "--format", "markdown")
    assert all(rule in report for rule in expected_rules["standard"])
    assert "75.0%" in report and "50.0%" in report
    label = f"{backend} ({'registryRead, ' if sys.platform == 'win32' else ''}no network)"
    assert f"Recorded sandboxes\n- `quality.tests`: {label}" in report
    assert f"sandbox: {label}" in invoke("runs", "show", run_id)
    assert {path.name: path.read_bytes() for path in target.iterdir()} == before


@needs_bundle_sandbox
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
    for rev, hit, miss in (("base", [1, 2], []), ("head", [1], [2])):
        (repo / "reports" / f"{rev}.json").write_text(
            json.dumps(
                {
                    "meta": {"version": "7.6.1", "format": 3, "branch_coverage": False},
                    "files": {
                        "src/a.py": {
                            "executed_lines": hit,
                            "missing_lines": miss,
                            "summary": {
                                "covered_lines": len(hit),
                                "missing_lines": len(miss),
                                "num_statements": len(hit) + len(miss),
                            },
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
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
        f"{PLUGIN_ID}/coverage_regression": "findings",
    }
    assert [f["rule_id"] for m in record["modules"] for f in m["findings"]] == [
        "coverage.line-regression"
    ]
    assert all(m["plugin"]["plugin_id"] == PLUGIN_ID for m in record["modules"])
    assert all(
        m["plugin"]["package_digest"] == bundle.load_lock()[0].digest for m in record["modules"]
    )


@needs_bundle_sandbox
def test_cli_run_reads_scoped_coverage_and_junit_history(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    reports = repo / "reports"
    reports.mkdir(parents=True)
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_bytes(b"first = 1\nsecond = 2\n")
    diff = tmp_path / "change.diff"
    diff.write_bytes(
        b"diff --git a/src/app.py b/src/app.py\n--- a/src/app.py\n+++ b/src/app.py\n"
        b"@@ -2 +2 @@\n-second = 1\n+second = 2\n"
    )
    scope = runner.invoke(app, ["coverage", "scope", "--diff", str(diff), "--head", "a" * 40])
    assert scope.exit_code == 0, scope.output
    (reports / "changed.json").write_text(scope.output, encoding="utf-8")
    (reports / "coverage.info").write_bytes(
        b"SF:src/app.py\nDA:1,1\nDA:2,0\nLF:2\nLH:1\nend_of_record\n"
    )
    for run_id, body in [("first", ""), ("second", "<failure/>")]:
        (reports / f"{run_id}.xml").write_text(
            f'<testsuite><testcase classname="app" name="test_app" file="src/app.py">'
            f"{body}</testcase></testsuite>",
            encoding="utf-8",
        )
    (reports / "history.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "revision": "a" * 40,
                "environment": "test-local",
                "runs": [
                    {
                        "id": run_id,
                        "report": f"reports/{run_id}.xml",
                        "sha256": hashlib.sha256(
                            (reports / f"{run_id}.xml").read_bytes()
                        ).hexdigest(),
                    }
                    for run_id in ("first", "second")
                ],
            }
        ),
        encoding="utf-8",
    )
    manifest = tmp_path / "m.yaml"
    manifest.write_text(
        """\
schema_version: 1
target: {id: demo, repository: example-org/demo, languages: [python]}
profiles: {p: [org.sarasec.quality/changed_coverage, org.sarasec.quality/test_history]}
plugin_checks:
  org.sarasec.quality/changed_coverage:
    mode: audit
    settings:
      reports: [reports/coverage.info]
      changed_scope: reports/changed.json
      min_changed_line_percent: 100
  org.sarasec.quality/test_history:
    mode: audit
    settings: {history_index: reports/history.json}
""",
        encoding="utf-8",
    )
    added = runner.invoke(app, ["plugins", "bundle", "add"])
    assert added.exit_code == 0, added.output
    before = {path: path.read_bytes() for path in repo.rglob("*") if path.is_file()}
    args = ["run", "--manifest", str(manifest), "--repo", str(repo), "--profile", "p", "--json"]
    result = runner.invoke(app, [*args, "--head", "a" * 40])
    assert result.exit_code == 0, result.output
    record = json.loads(result.output)
    assert record["verdict"]["status"] == "passed"
    expected = {
        f"{PLUGIN_ID}/changed_coverage": (
            "coverage.changed-line-below-threshold",
            "changed-line coverage 0.0% (0/1)",
        ),
        f"{PLUGIN_ID}/test_history": ("test.history.flaky", "report digests verified"),
    }
    assert {module["key"] for module in record["modules"]} == set(expected)
    for module in record["modules"]:
        assert module["status"] == "findings", module
        rule, detail = expected[module["key"]]
        assert detail in module["coverage"]["detail"]
        assert [item["rule_id"] for item in module["findings"]] == [rule]

    stale = runner.invoke(app, [*args, "--head", "b" * 40])
    assert stale.exit_code == 2, stale.output
    stale_modules = {module["key"]: module for module in json.loads(stale.output)["modules"]}
    assert stale_modules[f"{PLUGIN_ID}/changed_coverage"]["coverage"]["detail"] == (
        "Changed-line scope revision does not match the run head"
    )
    assert all(module["status"] == "incomplete" for module in stale_modules.values())
    assert all(module["coverage"]["analyzed"] == 0 for module in stale_modules.values())
    assert {path: path.read_bytes() for path in repo.rglob("*") if path.is_file()} == before


@needs_bundle_sandbox
def test_cli_run_checks_source_inside_the_sandbox(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    duplicate = "def copied():\n    value = 1\n    value += 2\n    return value\n"
    files = {
        "src/domain.py": "from storage import read\n\ndef load(flag):\n"
        "    if flag:\n        return read()\n    return None\n",
        "src/storage.py": "def read():\n    return 1\n",
        "copies/a.py": duplicate,
        "copies/b.py": duplicate,
    }
    for name, source in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(source.encode())
    manifest = tmp_path / "m.yaml"
    manifest.write_text(
        """\
schema_version: 1
target: {id: demo, repository: example-org/demo, languages: [python]}
profiles: {p: [quality.complexity, quality.duplication, quality.architecture]}
plugin_checks:
  org.sarasec.quality/complexity:
    mode: audit
    settings: {paths: [src/domain.py], max_cyclomatic: 1}
  org.sarasec.quality/duplication: {mode: audit, settings: {paths: [copies], min_lines: 3}}
  org.sarasec.quality/architecture:
    mode: audit
    settings: {forbidden: ["src/domain.py -> src/storage.py"]}
"""
    )
    assert runner.invoke(app, ["plugins", "bundle", "add"]).exit_code == 0

    result = runner.invoke(
        app, ["run", "--manifest", str(manifest), "--repo", str(repo), "--profile", "p", "--json"]
    )
    assert result.exit_code == 0, result.output
    modules = {module["key"]: module for module in json.loads(result.output)["modules"]}
    expected = {
        "quality.complexity": {("complexity/cyclomatic", "src/domain.py")},
        "quality.duplication": {
            ("duplication/duplicate-block", "copies/a.py"),
            ("duplication/duplicate-block", "copies/b.py"),
        },
        "quality.architecture": {("architecture/forbidden-import", "src/domain.py")},
    }
    assert set(modules) == set(expected)
    for key, findings in expected.items():
        module = modules[key]
        assert module["status"] == "findings", module
        assert module["coverage"]["analyzed"] > 0
        assert {(item["rule_id"], item["path"]) for item in module["findings"]} == findings
    assert {
        path.relative_to(repo).as_posix(): path.read_bytes()
        for path in repo.rglob("*")
        if path.is_file()
    } == {name: source.encode() for name, source in files.items()}


@needs_bundle_sandbox
def test_cli_run_checks_test_integrity_and_budgets_inside_the_sandbox(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    test = repo / "tests" / "test_app.py"
    test.write_bytes(b'def test_unchecked():\n    print("no assertion")\n')
    report = repo / "lighthouse.json"
    report.write_text(
        json.dumps(
            {
                "lighthouseVersion": "12.3.0",
                "audits": {
                    "largest-contentful-paint": {
                        "numericValue": 3200,
                        "numericUnit": "millisecond",
                    }
                },
                "configSettings": {"formFactor": "mobile", "throttlingMethod": "simulate"},
            }
        ),
        encoding="utf-8",
    )
    manifest = tmp_path / "m.yaml"
    manifest.write_text(
        """\
schema_version: 1
target: {id: demo, repository: example-org/demo, languages: [python]}
profiles: {p: [quality.test_integrity, quality.performance_budget]}
plugin_checks:
  org.sarasec.quality/performance_budget:
    mode: audit
    settings:
      reports: [lighthouse.json]
      budgets: ["largest-contentful-paint <= 2500"]
      min_samples: 1
"""
    )
    assert runner.invoke(app, ["plugins", "bundle", "add"]).exit_code == 0

    result = runner.invoke(
        app, ["run", "--manifest", str(manifest), "--repo", str(repo), "--profile", "p", "--json"]
    )
    assert result.exit_code == 0, result.output
    record = json.loads(result.output)
    modules = {module["key"]: module for module in record["modules"]}
    integrity = modules["quality.test_integrity"]
    assert integrity["status"] == "findings", integrity
    assert integrity["coverage"]["analyzed"] == 1
    assert [(item["rule_id"], item["path"]) for item in integrity["findings"]] == [
        ("test-integrity/no-assertions", "tests/test_app.py")
    ]
    budget = modules["quality.performance_budget"]
    assert budget["status"] == "findings", budget
    assert budget["coverage"]["analyzed"] == 1
    assert [(item["rule_id"], item["symbol"]) for item in budget["findings"]] == [
        ("budget/lighthouse", "largest-contentful-paint")
    ]
    assert test.read_bytes() == b'def test_unchecked():\n    print("no assertion")\n'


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
@pytest.mark.security_integration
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


# ---- the structural checks and the mutation runner through the OS sandbox --------------

STRUCTURE_MANIFEST = """\
schema_version: 1
target: {id: demo, repository: example-org/demo, languages: [python]}
profiles:
  p: [quality.complexity, quality.duplication, quality.architecture, quality.test_integrity]
plugin_checks:
  org.sarasec.quality/complexity: {mode: audit, settings: {max_cyclomatic: 2}}
  org.sarasec.quality/duplication: {mode: audit}
  org.sarasec.quality/architecture:
    mode: gate
    settings: {forbidden: ["pkg/a.py -> pkg/b.py"]}
  org.sarasec.quality/test_integrity: {mode: audit}
"""


@needs_sandbox
def test_cli_run_of_the_structural_checks_inside_the_sandbox(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "pkg" / "a.py").write_text(
        "from pkg import b\n\n\ndef f(x):\n    if x:\n        return b.g(x)\n    if x > 1:\n"
        "        return 2\n    return 0\n"
    )
    (repo / "pkg" / "b.py").write_text("def g(x):\n    return x\n")
    (repo / "tests" / "test_a.py").write_text("def test_f():\n    assert 1 + 1 == 2\n")
    manifest = tmp_path / "m.yaml"
    manifest.write_text(STRUCTURE_MANIFEST)
    assert runner.invoke(app, ["plugins", "bundle", "add"]).exit_code == 0
    before = sorted(p.relative_to(repo).as_posix() for p in repo.rglob("*"))

    result = runner.invoke(
        app, ["run", "--manifest", str(manifest), "--repo", str(repo), "--profile", "p", "--json"]
    )
    record = json.loads(result.output)
    by_key = {m["key"]: m for m in record["modules"]}
    assert {k: m["status"] for k, m in by_key.items()} == {
        "quality.complexity": "findings",
        "quality.duplication": "passed",
        "quality.architecture": "findings",
        "quality.test_integrity": "passed",
    }
    assert [f["rule_id"] for f in by_key["quality.architecture"]["findings"]] == [
        "architecture/forbidden-import"
    ]
    # Gated findings with no baseline cannot be told apart as new or existing: incomplete.
    assert result.exit_code == 2 and record["status"] == "incomplete"
    assert sorted(p.relative_to(repo).as_posix() for p in repo.rglob("*")) == before


@needs_sandbox
@pytest.mark.skipif(shutil.which("python3") is None, reason="needs python3 on PATH")
@pytest.mark.skipif(
    not (sys.platform.startswith("linux") or sys.platform == "darwin"),
    reason="test process containment needs Linux or macOS",
)
def test_cli_run_of_mutation_smoke_is_confined_to_the_workspace(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "calc.py").write_text("def is_adult(age):\n    return age >= 18\n")
    (repo / "tests" / "test_calc.py").write_text(
        "import unittest\nfrom calc import is_adult\n\n\nclass T(unittest.TestCase):\n"
        "    def test_adult(self):\n        self.assertTrue(is_adult(30))\n"
    )
    manifest = tmp_path / "m.yaml"
    manifest.write_text(
        "schema_version: 1\n"
        "target: {id: demo, repository: example-org/demo, languages: [python]}\n"
        "profiles: {p: [quality.mutation_smoke]}\n"
        "plugin_checks:\n"
        "  org.sarasec.quality/mutation_smoke:\n"
        "    mode: audit\n"
        "    settings:\n"
        "      targets: [calc.py]\n"
        '      test_command: ["python3", "-m", "unittest", "discover", "-s", "tests"]\n'
    )
    assert runner.invoke(app, ["plugins", "bundle", "add"]).exit_code == 0
    before = {
        p.relative_to(repo).as_posix(): p.read_bytes() for p in repo.rglob("*") if p.is_file()
    }

    result = runner.invoke(
        app,
        [
            "run",
            "--manifest",
            str(manifest),
            "--repo",
            str(repo),
            "--profile",
            "p",
            "--context",
            "manual",
            "--json",
        ],
    )
    record = json.loads(result.output)
    (module,) = record["modules"]
    assert module["status"] == "findings", module
    assert [f["message"] for f in module["findings"]] == [
        "mutant survived: `18` replaced by `19`; the tests still passed"
    ]
    after = {p.relative_to(repo).as_posix(): p.read_bytes() for p in repo.rglob("*") if p.is_file()}
    assert after == before


@needs_sandbox
@pytest.mark.skipif(shutil.which("python3") is None, reason="needs python3 on PATH")
@pytest.mark.skipif(
    not (sys.platform.startswith("linux") or sys.platform == "darwin"),
    reason="test process containment needs Linux or macOS",
)
def test_cli_mutation_smoke_stops_a_detached_process_with_a_clean_environment(
    tmp_path: Path,
) -> None:
    """The first test run starts a process in a new session with an empty environment and no
    shared pipes; every later run fails if it is still alive, which would hide the one surviving
    mutant."""
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "calc.py").write_text("def is_adult(age):\n    return age >= 18\n")
    (repo / "tests" / "test_calc.py").write_text(
        "import os, subprocess, sys, unittest\n"
        "from calc import is_adult\n\n"
        "PROBE = 'stray-probe-9f3a'\n\n\n"
        "def alive():\n"
        "    if sys.platform == 'darwin':\n"  # pgrep cannot see processes inside the sandbox
        "        try:\n"
        "            os.kill(int(open('stray.pid').read()), 0)\n"
        "        except (OSError, ValueError):\n"
        "            return False\n"
        "        return True\n"
        "    for n in os.listdir('/proc'):\n"
        "        try:\n"
        "            cmd = open(f'/proc/{n}/cmdline', 'rb').read()\n"
        "        except OSError:\n"
        "            continue\n"
        "        if n.isdigit() and PROBE.encode() in cmd:\n"
        "            return True\n"
        "    return False\n\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_adult(self):\n        self.assertTrue(is_adult(30))\n\n"
        "    def test_earlier_run_left_nothing(self):\n"
        "        if os.path.exists('started'):\n"
        "            self.assertFalse(alive())\n"
        "        else:\n"
        "            open('started', 'w').close()\n"
        '            code = (\'import os,time;open("stray.pid", "w").write(str(os.getpid()));\'\n'
        "                    'time.sleep(60)  # ' + PROBE)\n"
        "            quiet = subprocess.DEVNULL\n"
        "            subprocess.Popen([sys.executable, '-c', code], stdin=quiet, stdout=quiet,\n"
        "                             stderr=quiet, start_new_session=True, env={})\n"
    )
    manifest = tmp_path / "m.yaml"
    manifest.write_text(
        "schema_version: 1\n"
        "target: {id: demo, repository: example-org/demo, languages: [python]}\n"
        "profiles: {p: [quality.mutation_smoke]}\n"
        "plugin_checks:\n"
        "  org.sarasec.quality/mutation_smoke:\n"
        "    mode: audit\n"
        "    settings:\n"
        "      targets: [calc.py]\n"
        '      test_command: ["python3", "-m", "unittest", "discover", "-s", "tests"]\n'
    )
    assert runner.invoke(app, ["plugins", "bundle", "add"]).exit_code == 0
    result = runner.invoke(
        app,
        ["run", "--manifest", str(manifest), "--repo", str(repo), "--profile", "p"]
        + ["--context", "manual", "--json"],
    )
    (module,) = json.loads(result.output)["modules"]
    assert module["status"] == "findings", module
    assert [f["message"] for f in module["findings"]] == [
        "mutant survived: `18` replaced by `19`; the tests still passed"
    ]
