"""Default bundle: the Ruff and mypy checks (E-BPR03). Fixtures are synthetic."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import mypy_check
import pytest
import ruff_check
from _bundle import CheckError
from bundle_support import (
    PLUGIN_ID,
    fake_tool,
    module_of,
    python_only_path,
    registry_with_bundle,
    run_key,
)

from sarasec.findings.models import ModuleStatus, RunStatus

POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    r.mkdir()
    (r / "a.py").write_text("import os\nx: int = 'text'\n")
    return r


# ---- registration ----------------------------------------------------------------------


def test_bundle_registers_and_takes_over_the_builtin_keys(tmp_path: Path) -> None:
    registry = registry_with_bundle(tmp_path)
    plugin = registry.get(PLUGIN_ID)
    assert plugin is not None and plugin.available
    assert registry.alias_owner("quality.ruff") == f"{PLUGIN_ID}/ruff"
    assert registry.alias_owner("quality.mypy") == f"{PLUGIN_ID}/mypy"


# ---- Ruff parsing ----------------------------------------------------------------------

RUFF_JSON = json.dumps(
    [
        {
            "code": "F401",
            "message": "`os` imported but unused",
            "filename": "/ci/work/demo/src/a.py",
            "location": {"row": 3, "column": 8},
            "end_location": {"row": 3, "column": 10},
            "fix": {"message": "Remove unused import: `os`", "applicability": "safe", "edits": []},
        },
        {
            "code": None,
            "message": "SyntaxError: invalid syntax",
            "filename": "src/b.py",
            "location": {"row": 1, "column": 1},
            "end_location": None,
        },
        {
            "code": "E501",
            "message": "Line too long",
            "filename": "src/a.py",
            "location": {"row": 9, "column": 101},
            "end_location": {"row": 9, "column": 130},
        },
    ]
).encode()


def test_ruff_findings_keep_rule_codes_and_locations(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("x = 1\n")
    found = ruff_check.parse_findings(RUFF_JSON, str(tmp_path))
    by_rule = {f["rule_id"]: f for f in found}
    assert set(by_rule) == {"F401", "syntax-error", "E501"}
    assert by_rule["F401"]["path"] == "src/a.py", "a CI runner's absolute path maps to the checkout"
    assert by_rule["F401"]["span"] == {"line_start": 3, "line_end": 3}
    assert by_rule["F401"]["remediation_guidance"] == "Remove unused import: `os`"
    assert by_rule["syntax-error"]["severity"] == "high"
    assert by_rule["F401"]["severity"] == "medium" and by_rule["E501"]["severity"] == "low"


def test_ruff_path_outside_the_checkout_is_not_invented(tmp_path: Path) -> None:
    raw = json.dumps(
        [{"code": "F401", "message": "m", "filename": "/elsewhere/x.py", "location": {"row": 1}}]
    ).encode()
    (found,) = ruff_check.parse_findings(raw, str(tmp_path))
    assert found["path"] == "<outside-repository>"


@pytest.mark.parametrize(
    "raw", [b"not json", b'{"a": 1}', b'[{"message": 1}]', b'["x"]', b'[{"message": "m"}]']
)
def test_ruff_unexpected_output_is_refused(raw: bytes, tmp_path: Path) -> None:
    with pytest.raises(CheckError):
        ruff_check.parse_findings(raw, str(tmp_path))


def test_ruff_empty_output_means_no_findings(tmp_path: Path) -> None:
    assert ruff_check.parse_findings(b"", str(tmp_path)) == []


# ---- mypy parsing ----------------------------------------------------------------------

MYPY_FAILED = """\
src/a.py:3:5: error: Incompatible types in assignment  [assignment]
src/a.py:3:5: note: See https://mypy.readthedocs.io for more info
C:\\ci\\src\\b.py:7:1: warning: Unused "type: ignore" comment  [unused-ignore]
src/c.py:1:1: error: Cannot find implementation or library stub  [import-not-found]
Found 2 errors in 2 files (checked 12 source files)
"""


def test_mypy_findings_and_checked_module_count(tmp_path: Path) -> None:
    findings, checked, reason = mypy_check.parse_output(MYPY_FAILED, str(tmp_path))
    assert (checked, reason) == (12, None)
    assert [(f["rule_id"], f["severity"], f["path"]) for f in findings] == [
        ("assignment", "medium", "src/a.py"),
        ("unused-ignore", "low", "<outside-repository>"),
        ("import-not-found", "medium", "src/c.py"),
    ]
    assert not any("note" in f["message"] for f in findings), "notes are not findings"
    assert "[" not in findings[0]["message"], "the code is the rule id, not message text"


def test_mypy_success_summary(tmp_path: Path) -> None:
    out = "Success: no issues found in 1 source file\n"
    assert mypy_check.parse_output(out, str(tmp_path)) == ([], 1, None)


def test_mypy_early_stop_has_no_coverage(tmp_path: Path) -> None:
    out = (
        "a.py:1:1: error: invalid syntax  [syntax]\n"
        "Found 1 error in 1 file (errors prevented further checking)\n"
    )
    findings, checked, reason = mypy_check.parse_output(out, str(tmp_path))
    assert len(findings) == 1 and checked is None and reason is not None


@pytest.mark.parametrize("out", ["", "Traceback (most recent call last):\n", "all good\n"])
def test_mypy_output_without_a_summary_is_not_trusted(out: str, tmp_path: Path) -> None:
    with pytest.raises(CheckError):
        mypy_check.parse_output(out, str(tmp_path))


# ---- through the host, with synthetic tools --------------------------------------------

FAKE_RUFF = """
args = sys.argv[1:]
if args == ["--version"]:
    print("ruff 0.0.1")
elif "--show-files" in args:
    print("/x/a.py")
    print("/x/b.py")
elif "--output-format" in args:
    import json, os
    print(json.dumps([{"code": "F401", "message": "unused import", "location": {"row": 1},
                       "filename": os.getcwd() + "/a.py"}]))
else:
    sys.exit(9)
"""


@POSIX
def test_ruff_check_reports_findings_coverage_and_provenance(tmp_path: Path, repo: Path) -> None:
    fake_tool(tmp_path / "bin", "ruff", FAKE_RUFF)
    record = run_key(tmp_path, repo, "quality.ruff", bin_dir=tmp_path / "bin")
    module = module_of(record)
    assert module.key == "quality.ruff" and module.status is ModuleStatus.FINDINGS
    assert [(f.rule_id, f.path) for f in module.findings] == [("F401", "a.py")]
    assert module.coverage and (module.coverage.analyzed, module.coverage.unit) == (2, "files")
    assert module.engine == f"{PLUGIN_ID}/ruff" and module.engine_version == "0.0.1"
    assert module.plugin and module.plugin.plugin_id == PLUGIN_ID
    assert record.scanner_versions["ruff"] == "0.0.1"
    assert record.status is RunStatus.PASSED, "audit findings do not make the run incomplete"


@POSIX
def test_ruff_that_checked_nothing_is_incomplete(tmp_path: Path, repo: Path) -> None:
    fake_tool(
        tmp_path / "bin",
        "ruff",
        FAKE_RUFF.replace('print("/x/a.py")', "pass").replace('    print("/x/b.py")\n', ""),
    )
    module = module_of(run_key(tmp_path, repo, "quality.ruff", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "no Python files" in module.reason


@POSIX
def test_ruff_failure_is_an_error_not_a_pass(tmp_path: Path, repo: Path) -> None:
    fake_tool(
        tmp_path / "bin",
        "ruff",
        FAKE_RUFF.replace(
            'elif "--output-format" in args:', 'elif "--output-format" in args and 0:'
        ),
    )
    module = module_of(run_key(tmp_path, repo, "quality.ruff", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.ERROR


@POSIX
@pytest.mark.parametrize("key", ["quality.ruff", "quality.mypy"])
def test_missing_tool_is_incomplete(key: str, tmp_path: Path, repo: Path) -> None:
    only = python_only_path(tmp_path / "only-python")
    module = module_of(run_key(tmp_path, repo, key, search_path=only))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "required tool not found" in module.reason


@POSIX
def test_unsafe_path_setting_is_refused(tmp_path: Path, repo: Path) -> None:
    fake_tool(tmp_path / "bin", "ruff", FAKE_RUFF)
    module = module_of(
        run_key(tmp_path, repo, "quality.ruff", {"paths": ["../outside"]}, bin_dir=tmp_path / "bin")
    )
    assert module.status is ModuleStatus.ERROR
    assert module.reason is not None and "leave the repository" in module.reason


FAKE_MYPY = """
args = sys.argv[1:]
if args == ["--version"]:
    print("mypy 0.0.2 (compiled: no)")
else:
    print('a.py:2:1: error: Incompatible types  [assignment]')
    print("Found 1 error in 1 file (checked 4 source files)")
    sys.exit(1)
"""


@POSIX
def test_mypy_check_reports_findings_and_module_count(tmp_path: Path, repo: Path) -> None:
    fake_tool(tmp_path / "bin", "mypy", FAKE_MYPY)
    module = module_of(run_key(tmp_path, repo, "quality.mypy", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.FINDINGS
    assert [(f.rule_id, f.path) for f in module.findings] == [("assignment", "a.py")]
    assert module.coverage and (module.coverage.analyzed, module.coverage.unit) == (4, "modules")
    assert module.engine_version == "0.0.2"


@POSIX
def test_mypy_without_configured_files_is_incomplete_not_green(tmp_path: Path, repo: Path) -> None:
    body = FAKE_MYPY.split("else:")[0] + (
        'else:\n    print("usage: mypy [-h]", file=sys.stderr)\n'
        '    print("mypy: error: Missing target module, package, files, or command.", '
        "file=sys.stderr)\n    sys.exit(2)\n"
    )
    fake_tool(tmp_path / "bin", "mypy", body)
    module = module_of(run_key(tmp_path, repo, "quality.mypy", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "not configured" in module.reason


@POSIX
def test_mypy_garbage_output_is_an_error(tmp_path: Path, repo: Path) -> None:
    body = FAKE_MYPY.split("else:")[0] + 'else:\n    print("looks fine to me")\n'
    fake_tool(tmp_path / "bin", "mypy", body)
    module = module_of(run_key(tmp_path, repo, "quality.mypy", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.ERROR


# ---- through the host, with the real tools ---------------------------------------------


@POSIX
@pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff is not installed")
@pytest.mark.parametrize("fix_option", ["fix", "fix-only"])
def test_real_ruff(tmp_path: Path, repo: Path, fix_option: str) -> None:
    config = repo / "pyproject.toml"
    config.write_text(f"[tool.ruff]\nline-length = 100\n{fix_option} = true\n")
    before = {path.name: path.read_bytes() for path in repo.iterdir()}
    record = run_key(tmp_path, repo, "quality.ruff")
    module = module_of(record)
    assert module.status is ModuleStatus.FINDINGS
    assert "F401" in {f.rule_id for f in module.findings}
    assert module.coverage and module.coverage.analyzed >= 1  # Ruff also lints pyproject.toml
    assert module.coverage.detail and "config pyproject.toml sha256:" in module.coverage.detail
    assert {path.name: path.read_bytes() for path in repo.iterdir()} == before


@POSIX
@pytest.mark.skipif(shutil.which("mypy") is None, reason="mypy is not installed")
def test_real_mypy(tmp_path: Path, repo: Path) -> None:
    module = module_of(run_key(tmp_path, repo, "quality.mypy", {"paths": ["a.py"]}))
    assert module.status is ModuleStatus.FINDINGS
    assert {f.rule_id for f in module.findings} == {"assignment"}
    assert module.coverage and module.coverage.analyzed == 1
    assert not (repo / ".mypy_cache").exists(), "the checkout stays read-only"
    unconfigured = module_of(run_key(tmp_path, repo, "quality.mypy"))
    assert unconfigured.status is ModuleStatus.INCOMPLETE


@pytest.mark.parametrize(
    ("name", "contents", "reason"),
    [
        ("mypy.ini", "[mypy]\nplugins = example.py\n", "checkout-configured plugins"),
        ("setup.cfg", "[mypy]\npython-executable = other.exe\n", "staged Python interpreter"),
        (
            "pyproject.toml",
            '[tool.mypy]\nplugins = ["example.py"]\n',
            "checkout-configured plugins",
        ),
    ],
)
def test_windows_mypy_config_blocks_executable_settings(
    tmp_path: Path, name: str, contents: str, reason: str
) -> None:
    (tmp_path / name).write_text(contents, encoding="utf-8")
    path, problem = mypy_check.windows_config(tmp_path)
    assert not path
    assert problem is not None and reason in problem


@pytest.mark.parametrize(
    ("name", "contents"),
    [
        ("mypy.ini", "[mypy]\nignore_missing_imports = True\n"),
        ("mypy.ini", "[mypy]\nno_ignore_missing_imports = False\n"),
        ("mypy.ini", "[mypy]\n[mypy-app]\nignore_errors = True\n"),
        ("mypy.ini", "[mypy]\n[mypy-typed_dep]\nignore_missing_imports = yes\n"),
        ("mypy.ini", "[mypy]\n[mypy-app]\ndisable_error_code = import-not-found\n"),
        (
            "pyproject.toml",
            '[tool.mypy]\n[[tool.mypy.overrides]]\nmodule = "typed_dep"\n'
            "ignore_missing_imports = true\n",
        ),
    ],
)
def test_windows_mypy_config_refuses_missing_type_suppression(
    tmp_path: Path, name: str, contents: str
) -> None:
    (tmp_path / name).write_text(contents, encoding="utf-8")
    path, problem = mypy_check.windows_config(tmp_path)
    assert not path
    assert problem is not None and "cannot verify dependency type coverage" in problem


@pytest.mark.parametrize(
    ("source", "blocks_coverage"),
    [
        ("import dep  # type: ignore[import-not-found]\n", True),
        ("from dep import (\n    f,  # type: ignore\n)\n", True),
        ("# type: ignore\nimport dep\n", True),
        ("import dep  # type: ignore[]\n", True),
        ("# mypy: no-ignore-errors = false\nimport dep\n", True),
        ("# mypy: ignore-missing-imports\nimport dep\n", True),
        ("\ufeff# mypy: ignore-errors\nimport dep\n", True),
        ("value = 1\rimport dep  # type: ignore\r", True),
        ('"""\n# mypy: ignore-missing-imports\n"""\nimport dep\n', True),
        ('example = "import dep  # type: ignore[import-not-found]"\n', False),
        ("f('text')  # type: ignore[arg-type]\n", False),
        ("f('text')  # type: ignore\n", False),
    ],
)
def test_windows_mypy_checks_import_suppression_in_source(
    tmp_path: Path, source: str, blocks_coverage: bool
) -> None:
    path = tmp_path / "app.PY"
    path.write_bytes(source.encode())
    assert (mypy_check.windows_source_coverage_problem([path]) is not None) == blocks_coverage


def test_windows_mypy_refuses_an_incomplete_source_log(tmp_path: Path) -> None:
    (tmp_path / "app.py").touch()
    log = (
        b"LOG:  Found source:           BuildSource(path='app.py', module='app')\n"
        b"LOG:  Parsing app.py (app)\n"
        b"LOG:  Build finished in 0.2 seconds with 2 modules, and 0 errors\n"
    )
    assert mypy_check.windows_analyzed_sources(tmp_path, log, checked=1) is None


def test_windows_mypy_scope_accepts_duplicate_logs_and_synthetic_packages(tmp_path: Path) -> None:
    package = tmp_path / "with\u2028separator"
    package.mkdir()
    app = package / "app.py"
    app.touch()
    parsed = f"LOG:  Parsing {app} (namespace.app)\r\n"
    log = (
        f"LOG:  Found source:           BuildSource(path={str(app)!r}, module='namespace.app')\r\n"
        + parsed
        + parsed
        + f"LOG:  Parsing {package / '__init__.py'} (namespace)\r\n"
        + "LOG:  Build finished in 0.2 seconds with 2 modules, and 0 errors\r\n"
    ).encode()
    assert mypy_check.windows_analyzed_sources(tmp_path, log, checked=1) == {app.resolve()}


def test_windows_mypy_scope_requires_checkout_targets(tmp_path: Path) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "local.py").touch()
    (tmp_path / "tool.py").touch()
    log = (
        b"LOG:  Found source:           BuildSource(path='../tool.py', module='tool')\n"
        b"LOG:  Parsing ../tool.py (tool)\n"
        b"LOG:  Parsing local.py (local)\n"
        b"LOG:  Build finished in 0.2 seconds with 2 modules, and 0 errors\n"
    )
    assert mypy_check.windows_analyzed_sources(checkout, log, checked=1) is None


def test_windows_mypy_scope_counts_namespace_directories_without_scanning_them(
    tmp_path: Path,
) -> None:
    namespace = tmp_path / "namespace"
    namespace.mkdir()
    app = namespace / "app.py"
    app.touch()
    namespace_source = b"LOG:  Found source:           BuildSource(path='namespace', module='ns')\n"
    app_source = (
        b"LOG:  Found source:           BuildSource(path='namespace/app.py', module='app')\n"
    )
    namespace_parse = b"LOG:  Parsing namespace (ns)\n"
    log = (
        namespace_source
        + app_source
        + namespace_parse
        + b"LOG:  Parsing namespace/app.py (app)\n"
        + b"LOG:  Build finished in 0.2 seconds with 2 modules, and 0 errors\n"
    )
    assert mypy_check.windows_analyzed_sources(tmp_path, log, checked=2) == {app}
    empty_log = (
        namespace_source
        + namespace_parse
        + b"LOG:  Build finished in 0.2 seconds with 1 modules, and 0 errors\n"
    )
    assert mypy_check.windows_analyzed_sources(tmp_path, empty_log, checked=1) is None
