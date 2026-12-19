"""Default security bundle: the Semgrep check and its rule pack. Fixtures are synthetic."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
import sast_check
from _bundle import CheckError
from bundle_support import (
    ROOT,
    SECURITY_ID,
    fake_tool,
    module_of,
    needs_sandbox,
    python_only_path,
    run_key,
)

from sarasec.findings.models import ModuleStatus, RunStatus

POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)
SOURCE_LINE = 'password = "synthetic-source-line"'


def result(rule: str = "sarasec-python-subprocess-shell", **extra: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "check_id": rule,
        "path": "a.py",
        "start": {"line": 14, "col": 5, "offset": 285},
        "end": {"line": 15, "col": 45, "offset": 325},
        "extra": {
            "message": "A shell is started for a subprocess call.",
            "metadata": {"category": "injection", "confidence": "HIGH", "cwe": "CWE-78"},
            "severity": "ERROR",
            "fingerprint": "requires login",
            "lines": SOURCE_LINE,
        },
    }
    item.update(extra)
    return item


def output(
    results: list[dict[str, Any]] | None = None,
    errors: list[dict[str, Any]] | None = None,
    scanned: list[str] | None = None,
) -> bytes:
    body = {
        "version": "1.185.0",
        "results": results or [],
        "errors": errors or [],
        "paths": {"scanned": ["a.py", "b.js"] if scanned is None else scanned},
    }
    return json.dumps(body).encode()


# ---- parsing ---------------------------------------------------------------------------


def test_a_result_keeps_rule_location_severity_and_cwe_but_not_the_source_line(
    tmp_path: Path,
) -> None:
    findings, scanned, warnings = sast_check.parse_report(output([result()]), str(tmp_path))
    assert (scanned, warnings) == (2, [])
    (found,) = findings
    assert found["rule_id"] == "sarasec-python-subprocess-shell" and found["path"] == "a.py"
    assert found["span"] == {"line_start": 14, "line_end": 15}
    assert (found["severity"], found["confidence"]) == ("high", "high")
    assert found["source_diagnostic_id"] == "CWE-78"
    assert SOURCE_LINE not in json.dumps(found), "a matched line may hold the secret it flags"


def test_a_rule_id_prefixed_by_its_config_path_is_reduced_to_the_rule() -> None:
    (found,) = sast_check.parse_report(
        output([result("home.user.pack.sarasec-js-eval-dynamic")]), "/nowhere"
    )[0]
    assert found["rule_id"] == "sarasec-js-eval-dynamic"


@pytest.mark.parametrize(
    ("level", "confidence", "severity", "expected_confidence"),
    [
        ("WARNING", "MEDIUM", "medium", "medium"),
        ("INFO", "LOW", "low", "low"),
        ("X", "?", "medium", "medium"),
    ],
)
def test_severity_and_confidence_mapping(
    level: str, confidence: str, severity: str, expected_confidence: str
) -> None:
    item = result()
    item["extra"]["severity"] = level
    item["extra"]["metadata"]["confidence"] = confidence
    (found,) = sast_check.parse_report(output([item]), "/nowhere")[0]
    assert (found["severity"], found["confidence"]) == (severity, expected_confidence)


@pytest.mark.parametrize(
    ("values", "statement", "expected"),
    [
        ('("red", "blue")', 'cur.execute(f"DELETE FROM {item}")', False),
        ('("red", user)', 'cur.execute(f"DELETE FROM {item}")', True),
        ('("red", "blue")', 'cur.execute(f"DELETE FROM {item} WHERE {user}")', True),
        ('("red", "blue")', 'item = user; cur.execute(f"DELETE FROM {item}")', True),
        ('("red", "blue")', 'cur.execute(f"DELETE FROM {item:{user}}")', True),
        ('("red", "blue")', 'get_cursor(item := user).execute(f"DELETE FROM {item}")', True),
    ],
)
def test_only_literal_identifier_loop_calls_are_filtered(
    tmp_path: Path, values: str, statement: str, expected: bool
) -> None:
    (tmp_path / "a.py").write_text(f"for item in {values}:\n    {statement}\n")
    call = statement.rsplit("; ", 1)[-1]
    item = result(
        "sarasec-python-sql-string-building",
        start={"line": 2, "col": statement.index(call) + 5},
        end={"line": 2, "col": len(statement) + 5},
    )

    findings, scanned, warnings = sast_check.parse_report(output([item]), str(tmp_path))

    assert bool(findings) is expected
    assert (scanned, warnings) == (2, [])


def test_warnings_are_returned_by_kind_and_keep_the_findings() -> None:
    warnings: list[dict[str, Any]] = [
        {"level": "warn", "type": "Timeout", "message": "x"},
        {"level": "warn", "type": ["PartialParsing", [{"line": 1}]], "message": "y"},
    ]
    findings, scanned, kinds = sast_check.parse_report(
        output([result()], errors=warnings), "/nowhere"
    )
    assert (len(findings), scanned, kinds) == (1, 2, ["Timeout", "PartialParsing"])


def test_a_scan_error_makes_the_scan_untrustworthy() -> None:
    with pytest.raises(CheckError, match="scan error"):
        sast_check.parse_report(
            output(errors=[{"level": "error", "type": "Rule parse error"}]), "/n"
        )


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[]",
        b'{"results": [], "errors": []}',
        b'{"results": "x", "errors": [], "paths": {"scanned": []}}',
        b'{"results": [{"check_id": "r"}], "errors": [], "paths": {"scanned": []}}',
    ],
)
def test_unexpected_output_is_refused(raw: bytes) -> None:
    with pytest.raises(CheckError):
        sast_check.parse_report(raw, "/nowhere")


# ---- through the host, with a synthetic tool ---------------------------------------------


def fake(version: str = "1.185.0", code: int = 0, **kwargs: Any) -> str:
    body = output(kwargs.get("results"), kwargs.get("errors"), kwargs.get("scanned")).decode()
    return f"""
args = sys.argv[1:]
if args == ["--version"]:
    print("{version}")
elif args[:1] == ["scan"]:
    assert "--metrics=off" in args and "--disable-version-check" in args
    assert args[args.index("--config") + 1].endswith("rules/sarasec-sast.yaml")
    print({body!r})
    sys.exit({code})
else:
    sys.exit(9)
"""


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    r.mkdir()
    (r / "a.py").write_text("x = 1\n")
    return r


@POSIX
def test_sast_check_reports_findings_coverage_and_provenance(tmp_path: Path, repo: Path) -> None:
    fake_tool(tmp_path / "bin", "semgrep", fake(results=[result()]))
    record = run_key(tmp_path, repo, "security.sast", bin_dir=tmp_path / "bin")
    module = module_of(record)
    assert module.key == "security.sast" and module.status is ModuleStatus.FINDINGS
    assert [(f.rule_id, f.path) for f in module.findings] == [
        ("sarasec-python-subprocess-shell", "a.py")
    ]
    assert module.coverage and (module.coverage.analyzed, module.coverage.unit) == (2, "files")
    assert module.plugin and module.plugin.plugin_id == SECURITY_ID
    assert module.engine_version == "1.185.0"
    assert record.scanner_versions["sarasec-sast-rules"].startswith("sha256:")
    assert record.status is RunStatus.PASSED
    assert SOURCE_LINE not in record.model_dump_json()


@POSIX
def test_a_scan_of_no_files_is_incomplete(tmp_path: Path, repo: Path) -> None:
    fake_tool(tmp_path / "bin", "semgrep", fake(scanned=[]))
    module = module_of(run_key(tmp_path, repo, "security.sast", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "scanned no files" in module.reason


@POSIX
def test_an_unsupported_major_version_is_incomplete(tmp_path: Path, repo: Path) -> None:
    fake_tool(tmp_path / "bin", "semgrep", fake(version="2.0.0", results=[result()]))
    module = module_of(run_key(tmp_path, repo, "security.sast", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.INCOMPLETE and not module.findings


@POSIX
@pytest.mark.parametrize("kind", ["Timeout", "Syntax error", "OutOfMemory"])
def test_a_warning_that_left_analysis_incomplete_is_not_a_pass(
    kind: str, tmp_path: Path, repo: Path
) -> None:
    warning = {"level": "warn", "type": kind, "message": "could not analyze a.py"}
    fake_tool(
        tmp_path / "bin", "semgrep", fake(results=[result()], errors=[warning], scanned=["a.py"])
    )
    record = run_key(tmp_path, repo, "security.sast", bin_dir=tmp_path / "bin")
    module = module_of(record)
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and kind in module.reason
    assert len(module.findings) == 1, "what was found is still reported"
    assert record.status is RunStatus.INCOMPLETE


@POSIX
def test_a_failing_or_erroring_scan_is_an_error(tmp_path: Path, repo: Path) -> None:
    fake_tool(tmp_path / "bin", "semgrep", fake(code=2))
    failed = module_of(run_key(tmp_path, repo, "security.sast", bin_dir=tmp_path / "bin"))
    assert failed.status is ModuleStatus.ERROR
    fake_tool(tmp_path / "bin", "semgrep", fake(errors=[{"level": "error", "type": "Timeout"}]))
    errored = module_of(run_key(tmp_path, repo, "security.sast", bin_dir=tmp_path / "bin"))
    assert errored.status is ModuleStatus.ERROR


@POSIX
def test_missing_tool_is_incomplete(tmp_path: Path, repo: Path) -> None:
    only = python_only_path(tmp_path / "only-python")
    module = module_of(run_key(tmp_path, repo, "security.sast", search_path=only))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "required tool not found" in module.reason


# ---- through the host, with the real tool --------------------------------------------------


@POSIX
@needs_sandbox
@pytest.mark.security_integration
@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep is not installed")
def test_real_semgrep_finds_every_positive_and_nothing_in_the_negatives(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    fixtures = ROOT / "tests" / "fixtures" / "sast"
    shutil.copy(fixtures / "sarasec-sast.py", repo / "app.py")
    shutil.copy(fixtures / "sarasec-sast.js", repo / "app.js")
    record = run_key(tmp_path, repo, "security.sast", sandbox=True)
    module = module_of(record)
    assert module.status is ModuleStatus.FINDINGS, module.reason
    assert module.coverage and module.coverage.analyzed == 2
    expected = {
        line.split(":", 1)[1].strip()
        for f in fixtures.glob("sarasec-sast.*")
        for line in f.read_text().splitlines()
        if line.strip().startswith(("# ruleid:", "// ruleid:"))
    }
    assert {f.rule_id for f in module.findings} == expected
    by_line = {(f.path, f.rule_id) for f in module.findings}
    assert ("app.py", "sarasec-python-eval-dynamic") in by_line
    assert not (repo / ".semgrep").exists(), "the checkout stays read-only"


@POSIX
@needs_sandbox
@pytest.mark.security_integration
@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep is not installed")
def test_real_semgrep_distinguishes_literal_and_dynamic_sql_identifiers(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def example(cur, column):\n"
        '    for item in ("red", "blue"):\n'
        '        cur.execute(f"DELETE FROM {item}")\n'
        '    for item in ("red", column):\n'
        '        cur.execute(f"DELETE FROM {item}")\n'
    )

    module = module_of(run_key(tmp_path, repo, "security.sast", sandbox=True))

    assert module.status is ModuleStatus.FINDINGS, module.reason
    assert module.coverage and module.coverage.analyzed == 1
    assert [
        (finding.rule_id, finding.span.line_start if finding.span else None)
        for finding in module.findings
    ] == [("sarasec-python-sql-string-building", 5)]
