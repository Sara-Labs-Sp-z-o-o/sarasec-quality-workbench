"""Contract tests for the pinned React Doctor JSON report reader."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path, PurePosixPath
from typing import Any

import pytest
import react_doctor_check
from _bundle import Artifact, CheckError, Result
from bundle_support import module_of, python_only_path, run_key

from sarasec.findings.models import ModuleStatus, RunStatus

KEY = "org.sarasec.quality/react_doctor"
SOURCE_MESSAGE = "A synthesized source expression containing PRIVATE_PAYLOAD"


def diagnostic() -> dict[str, Any]:
    return {
        "plugin": "react-doctor",
        "rule": "no-derived-state",
        "severity": "warning",
        "filePath": "src/App.jsx",
        "line": 8,
        "endLine": 9,
        "message": SOURCE_MESSAGE,
    }


def report(*diagnostics: dict[str, Any], files: list[str] | None = None) -> dict[str, Any]:
    analyzed = ["src/App.jsx"] if files is None else files
    return {
        "ok": True,
        "schemaVersion": 3,
        "version": "0.9.23",
        "mode": "full",
        "directory": "/project",
        "diff": None,
        "reactDetected": True,
        "summary": {
            "totalDiagnosticCount": len(diagnostics),
            "errorCount": sum(d["severity"] == "error" for d in diagnostics),
            "warningCount": sum(d["severity"] == "warning" for d in diagnostics),
            "score": None,
        },
        "projects": [
            {
                "directory": "/project",
                "diagnostics": list(diagnostics),
                "complete": True,
                "skippedChecks": [],
                "score": None,
                "analyzedFiles": analyzed,
                "analyzedFileCount": len(analyzed),
                "scannedFileCount": len(analyzed),
            }
        ],
        "diagnostics": list(diagnostics),
    }


def parse(data: dict[str, Any]) -> Result:
    return react_doctor_check.parse_report(
        Artifact("reports/react-doctor.json", json.dumps(data).encode(), "a" * 64),
        PurePosixPath("packages/ui"),
    )


def test_diagnostics_use_stable_rule_and_location_without_raw_text() -> None:
    result = parse(report(diagnostic(), files=["src/App.jsx", "src/Clean.jsx"]))
    assert result.analyzed == 2
    assert result.tool_version == "0.9.23"
    (finding,) = result.findings
    assert finding["rule_id"] == "react-doctor/no-derived-state"
    assert finding["path"] == "packages/ui/src/App.jsx"
    assert finding["span"] == {"line_start": 8, "line_end": 9}
    assert SOURCE_MESSAGE not in json.dumps(finding)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("ok", False),
        ("error", {"message": SOURCE_MESSAGE}),
        ("summary", {}),
        ("diagnostics", []),
    ],
)
def test_failed_and_contradictory_reports_are_rejected(key: str, value: object) -> None:
    data = report(diagnostic())
    data[key] = value
    with pytest.raises(CheckError):
        parse(data)


@pytest.mark.parametrize(
    ("key", "value"),
    [("version", "0.9.24"), ("schemaVersion", 2), ("mode", "changed"), ("reactDetected", False)],
)
def test_unsupported_report_cannot_provide_clean_evidence(key: str, value: object) -> None:
    data = report()
    data[key] = value
    assert parse(data).analyzed == 0


@pytest.mark.parametrize("reason", ["incomplete", "skipped check", "skipped project"])
def test_partial_results_keep_findings_without_claiming_coverage(reason: str) -> None:
    data = report(diagnostic())
    if reason == "incomplete":
        data["projects"][0]["complete"] = False
    elif reason == "skipped check":
        data["projects"][0]["skippedChecks"] = ["lint"]
    else:
        data["skippedProjects"] = [{"directory": "/project/packages/two", "reason": "max-duration"}]
    result = parse(data)
    assert result.analyzed == 0 and len(result.findings) == 1


@pytest.mark.parametrize("path", ["../out.jsx", "/out.jsx", r"C:\out.jsx", "src/a\n.jsx"])
def test_paths_cannot_escape_or_inject_control_characters(path: str) -> None:
    item = {**diagnostic(), "filePath": path}
    with pytest.raises(CheckError, match="unsafe repository-relative path"):
        parse(report(item, files=[path]))


def test_empty_scan_cannot_provide_clean_evidence() -> None:
    assert parse(report(files=[])).analyzed == 0


def test_scanned_and_analyzed_totals_must_agree() -> None:
    data = report()
    data["projects"][0]["scannedFileCount"] = 0
    with pytest.raises(CheckError, match="scanned and analyzed"):
        parse(data)


def test_special_report_file_is_not_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if sys.platform == "win32":
        pytest.skip("FIFO is available on POSIX")
    monkeypatch.chdir(tmp_path)
    os.mkfifo(tmp_path / "evidence.json")
    result = react_doctor_check.run({"reports": ["evidence.json"]})
    assert result.analyzed == 0
    assert result.detail is not None and "evidence.json" in result.detail


@pytest.mark.skipif(sys.platform == "win32", reason="this report reader requires a POSIX sandbox")
def test_report_ingest_does_not_require_node_or_execute_target_code(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    report_path = repo / "evidence.json"
    report_path.write_text(json.dumps(report(diagnostic())), encoding="utf-8")
    (repo / "doctor.config.js").write_text("throw Error('do not run me')", encoding="utf-8")
    result = run_key(
        tmp_path,
        repo,
        KEY,
        {"reports": [report_path.name], "project_path": "packages/ui"},
        search_path=python_only_path(tmp_path / "bin"),
    )
    module = module_of(result)
    assert result.status is RunStatus.PASSED
    assert module.status is ModuleStatus.FINDINGS
    assert module.coverage is not None and module.coverage.analyzed == 1
    assert module.engine_version == "0.9.23"
    assert module.findings[0].path == "packages/ui/src/App.jsx"
    assert SOURCE_MESSAGE not in result.model_dump_json()


@pytest.mark.parametrize("declared", [1, 2])
def test_duplicate_analyzed_paths_are_inconsistent(declared: int) -> None:
    data = report(files=["src/App.jsx", "src/App.jsx"])
    project = data["projects"][0]
    project["analyzedFileCount"] = project["scannedFileCount"] = declared
    with pytest.raises(CheckError, match="duplicate"):
        parse(data)
