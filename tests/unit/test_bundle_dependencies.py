"""Default security bundle: OSV-Scanner report ingestion. Advisories here are synthetic."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import dependencies_check
import pytest
from _bundle import Artifact, CheckError
from bundle_support import SECURITY_ID, module_of, run_key

from sarasec.core.executor import sandbox_available
from sarasec.findings.models import ModuleStatus, RunStatus

POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)


def vuln(ident: str, fixed: str | None = "2.0.0", **extra: Any) -> dict[str, Any]:
    events: list[dict[str, str]] = [{"introduced": "0"}]
    if fixed:
        events.append({"fixed": fixed})
    return {
        "id": ident,
        "summary": f"synthetic advisory {ident}",
        "affected": [
            {
                "package": {"name": "libfoo", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
        **extra,
    }


def report(*packages: dict[str, Any], source: str = "/ci/work/demo/uv.lock") -> dict[str, Any]:
    results = [{"source": {"path": source, "type": "lockfile"}, "packages": list(packages)}]
    return {"results": results if packages else [], "experimental_config": {}}


def package(name: str, version: str, vulns: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {"package": {"name": name, "version": version, "ecosystem": "PyPI"}}
    if vulns:
        entry["vulnerabilities"] = vulns
        entry["groups"] = [{"ids": [v["id"] for v in vulns], "max_severity": "7.5"}]
    return entry


def artifact(data: Any, path: str = "reports/osv.json") -> Artifact:
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    return Artifact(path, raw, "0" * 64)


# ---- parsing ---------------------------------------------------------------------------


def test_an_advisory_and_its_aliases_are_one_finding(tmp_path: Path) -> None:
    pkg = package("libfoo", "1.0.0")
    first, alias = vuln("PYSEC-0000-1"), vuln("GHSA-synth-0000-0001")
    pkg["vulnerabilities"] = [first, alias]
    pkg["groups"] = [{"ids": ["PYSEC-0000-1", "GHSA-synth-0000-0001"], "max_severity": "9.8"}]
    findings, packages, sources = dependencies_check.parse_report(
        artifact(report(pkg, package("clean", "1.0.0"))), str(tmp_path)
    )
    assert (packages, sources) == (2, 1)
    (found,) = findings
    assert found["rule_id"] == "PYSEC-0000-1" and found["severity"] == "critical"
    assert found["path"] == "reports/osv.json", "an unplaceable lockfile points at the report"
    assert "libfoo 1.0.0" in found["message"]
    assert found["remediation_guidance"] == "Upgrade libfoo to 2.0.0"
    assert found["source_diagnostic_id"] == "PYSEC-0000-1,GHSA-synth-0000-0001"


def test_the_lockfile_path_is_mapped_into_the_checkout(tmp_path: Path) -> None:
    (tmp_path / "uv.lock").write_text("")
    pkg = package("libfoo", "1.0.0", [vuln("OSV-S-1")])
    (found,) = dependencies_check.parse_report(artifact(report(pkg)), str(tmp_path))[0]
    assert found["path"] == "uv.lock"


@pytest.mark.parametrize(
    ("score", "named", "expected"),
    [
        ("9.1", None, "critical"),
        ("7.0", None, "high"),
        ("4.0", None, "medium"),
        ("3.9", None, "low"),
        (None, "HIGH", "high"),
        (None, "MODERATE", "medium"),
        (None, None, "medium"),
        ("not a number", "LOW", "low"),
    ],
)
def test_severity_prefers_the_score_then_the_named_level(
    score: object, named: object, expected: str
) -> None:
    assert dependencies_check.severity(score, named) == expected


def test_a_vulnerability_without_a_group_still_counts() -> None:
    pkg = package("libfoo", "1.0.0")
    pkg["vulnerabilities"] = [vuln("OSV-S-2", fixed=None)]
    (found,) = dependencies_check.parse_report(artifact(report(pkg)), "/nowhere")[0]
    assert found["rule_id"] == "OSV-S-2" and "remediation_guidance" not in found


def test_a_report_with_only_clean_packages_has_coverage_and_no_findings() -> None:
    findings, packages, _ = dependencies_check.parse_report(
        artifact(report(package("a", "1"), package("b", "2"))), "/nowhere"
    )
    assert (findings, packages) == ([], 2)


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[]",
        b'{"runs": []}',
        b'{"results": [{"packages": []}]}',
        b'{"results": [{"source": {"path": "x"}, "packages": [{"package": {"name": "a"}}]}]}',
        b'{"results": [{"source": {"path": "x"}, "packages": "no"}]}',
    ],
)
def test_other_shapes_are_refused(raw: bytes) -> None:
    with pytest.raises(CheckError):
        dependencies_check.parse_report(artifact(raw), "/nowhere")


@pytest.mark.parametrize(
    "bad", [{"summary": "no id"}, {"id": ""}, {"id": 7}, "PYSEC-1", None], ids=repr
)
def test_a_malformed_vulnerability_is_refused_not_dropped(bad: Any) -> None:
    pkg = package("libfoo", "1.0.0", [vuln("OSV-S-1")])
    pkg["vulnerabilities"].append(bad)
    with pytest.raises(CheckError, match="no advisory id"):
        dependencies_check.parse_report(artifact(report(pkg)), "/nowhere")


def test_a_malformed_group_is_refused() -> None:
    pkg = package("libfoo", "1.0.0", [vuln("OSV-S-1")])
    pkg["groups"] = ["OSV-S-1"]
    with pytest.raises(CheckError, match="group"):
        dependencies_check.parse_report(artifact(report(pkg)), "/nowhere")


# ---- through the host ------------------------------------------------------------------


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "reports").mkdir(parents=True)
    (r / "uv.lock").write_text("")
    return r


def write(repo: Path, data: Any, name: str = "osv.json") -> None:
    (repo / "reports" / name).write_text(json.dumps(data), encoding="utf-8")


CONFIG = {"reports": ["reports/osv.json"]}


@POSIX
def test_report_findings_coverage_and_provenance(tmp_path: Path, repo: Path) -> None:
    write(repo, report(package("libfoo", "1.0.0", [vuln("OSV-S-1")]), package("ok", "1")))
    record = run_key(tmp_path, repo, "security.dependencies", CONFIG)
    module = module_of(record)
    assert module.key == "security.dependencies" and module.status is ModuleStatus.FINDINGS
    assert [(f.rule_id, f.path) for f in module.findings] == [("OSV-S-1", "uv.lock")]
    assert module.coverage and (module.coverage.analyzed, module.coverage.unit) == (2, "packages")
    assert module.plugin and module.plugin.plugin_id == SECURITY_ID
    assert record.scanner_versions["osv-reports"].startswith("sha256:")
    assert record.status is RunStatus.PASSED


@pytest.mark.skipif(
    not (
        os.environ.get("SARASEC_WINDOWS_PROBE") if sys.platform == "win32" else sandbox_available()
    ),
    reason="requires a working OS sandbox or the Windows CI fixture",
)
def test_sandboxed_dependency_reader_maps_the_original_lockfile(tmp_path: Path, repo: Path) -> None:
    # The longest-suffix fallback would choose this nested lockfile in staging.
    nested = repo / repo.name / "uv.lock"
    nested.parent.mkdir()
    nested.write_text("")
    write(
        repo,
        report(
            package("libfoo", "1.0.0", [vuln("OSV-SYNTHETIC-1")]),
            package("clean", "1"),
            source=str(repo / "uv.lock"),
        ),
    )
    before = (repo / "reports" / "osv.json").read_bytes()

    record = run_key(tmp_path, repo, "security.dependencies", CONFIG, sandbox=True)
    module = module_of(record)

    assert module.status is ModuleStatus.FINDINGS, module.reason
    assert [(f.rule_id, f.path) for f in module.findings] == [("OSV-SYNTHETIC-1", "uv.lock")]
    assert module.coverage and (module.coverage.analyzed, module.coverage.unit) == (2, "packages")
    assert module.plugin and module.plugin.plugin_id == SECURITY_ID
    assert record.scanner_versions["osv-reports"].startswith("sha256:")
    assert (repo / "reports" / "osv.json").read_bytes() == before


@POSIX
def test_a_clean_report_with_packages_passes(tmp_path: Path, repo: Path) -> None:
    write(repo, report(package("ok", "1")))
    record = run_key(tmp_path, repo, "security.dependencies", CONFIG)
    assert module_of(record).status is ModuleStatus.PASSED and record.status is RunStatus.PASSED


@POSIX
def test_a_report_that_lists_no_packages_is_not_a_pass(tmp_path: Path, repo: Path) -> None:
    write(repo, report())
    module = module_of(run_key(tmp_path, repo, "security.dependencies", CONFIG))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "--all-packages" in module.reason


@POSIX
def test_no_configured_report_is_incomplete(tmp_path: Path, repo: Path) -> None:
    module = module_of(run_key(tmp_path, repo, "security.dependencies"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "not configured" in module.reason


@POSIX
def test_a_missing_report_is_incomplete_and_keeps_what_was_read(tmp_path: Path, repo: Path) -> None:
    write(repo, report(package("libfoo", "1", [vuln("OSV-S-1")])))
    config = {"reports": ["reports/osv.json", "reports/missing.json"]}
    module = module_of(run_key(tmp_path, repo, "security.dependencies", config))
    assert module.status is ModuleStatus.INCOMPLETE and len(module.findings) == 1


@POSIX
def test_a_package_with_a_malformed_vulnerability_never_passes_through_the_host(
    tmp_path: Path, repo: Path
) -> None:
    pkg = package("libfoo", "1.0.0", [vuln("OSV-S-1")])
    pkg["vulnerabilities"] = [{"summary": "an advisory with no id"}]
    write(repo, report(pkg))
    record = run_key(tmp_path, repo, "security.dependencies", CONFIG)
    assert module_of(record).status is ModuleStatus.ERROR
    assert record.status is not RunStatus.PASSED


@POSIX
def test_a_report_in_another_format_is_an_error(tmp_path: Path, repo: Path) -> None:
    write(repo, {"version": "2.1.0", "runs": []})
    module = module_of(run_key(tmp_path, repo, "security.dependencies", CONFIG))
    assert module.status is ModuleStatus.ERROR


@POSIX
def test_report_ingestion_off_is_incomplete(tmp_path: Path, repo: Path) -> None:
    write(repo, report(package("ok", "1")))
    module = module_of(run_key(tmp_path, repo, "security.dependencies", CONFIG, ingest="off"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "ci_artifact_ingest is off" in module.reason


@POSIX
def test_a_report_path_outside_the_checkout_is_refused(tmp_path: Path, repo: Path) -> None:
    module = module_of(
        run_key(tmp_path, repo, "security.dependencies", {"reports": ["../osv.json"]})
    )
    assert module.status is ModuleStatus.ERROR
