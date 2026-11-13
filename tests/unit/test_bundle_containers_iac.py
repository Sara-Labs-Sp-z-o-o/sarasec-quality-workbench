"""Default security bundle: the Trivy configuration check. Fixtures are synthetic."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

import containers_iac_check as check
import pytest
from _bundle import CheckError
from bundle_support import SECURITY_ID, fake_tool, module_of, python_only_path, run_key

from sarasec.findings.models import ModuleStatus, RunStatus

POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)
SOURCE_LINE = 'ENV API_PASSWORD="synthetic-source-line"'


def misconfiguration(rule: str = "DS-0001", **extra: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "Type": "Dockerfile Security Check",
        "ID": rule,
        "AVDID": f"AVD-{rule}",
        "Title": "':latest' tag used",
        "Message": "Specify a tag in the 'FROM' statement for image 'ubuntu'",
        "Resolution": "Add a tag to the image in the 'FROM' statement",
        "Severity": "MEDIUM",
        "Status": "FAIL",
        "CauseMetadata": {
            "StartLine": 1,
            "EndLine": 2,
            "Code": {"Lines": [{"Number": 1, "Content": SOURCE_LINE}]},
        },
    }
    item.update(extra)
    return item


def target(
    name: str = "Dockerfile", kind: str = "dockerfile", failures: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "Target": name,
        "Class": "config",
        "Type": kind,
        "MisconfSummary": {"Successes": 20, "Failures": len(failures or [])},
    }
    if failures:
        body["Misconfigurations"] = failures
    return body


def output(results: list[dict[str, Any]] | None = None, schema: int = 2) -> bytes:
    body: dict[str, Any] = {"SchemaVersion": schema, "Trivy": {"Version": "0.76.2"}}
    if results is not None:
        body["Results"] = results
    return json.dumps(body).encode()


# ---- parsing ---------------------------------------------------------------------------


def test_a_misconfiguration_keeps_rule_location_severity_and_guidance_but_not_the_source(
    tmp_path: Path,
) -> None:
    findings, examined = check.parse_report(
        output([target(failures=[misconfiguration()])]), str(tmp_path)
    )
    assert dict(examined) == {"dockerfile": 1}
    (found,) = findings
    assert (found["rule_id"], found["path"], found["severity"]) == (
        "DS-0001",
        "Dockerfile",
        "medium",
    )
    assert found["span"] == {"line_start": 1, "line_end": 2}
    assert found["source_diagnostic_id"] == "AVD-DS-0001"
    assert found["remediation_guidance"] == "Add a tag to the image in the 'FROM' statement"
    assert SOURCE_LINE not in json.dumps(found), "a matched line may hold the secret it flags"


def test_examined_targets_are_counted_by_the_type_trivy_reported() -> None:
    results = [
        target("Dockerfile", "dockerfile"),
        target("Dockerfile.dev", "dockerfile"),
        target("k8s/pod.yaml", "kubernetes", [misconfiguration("KSV001")]),
    ]
    findings, examined = check.parse_report(output(results), "/nowhere")
    assert dict(examined) == {"dockerfile": 2, "kubernetes": 1}
    assert "terraform" not in examined, "coverage is never claimed for what was not seen"
    assert len(findings) == 1


@pytest.mark.parametrize(
    ("level", "severity"),
    [("CRITICAL", "critical"), ("HIGH", "high"), ("LOW", "low"), ("UNKNOWN", "medium")],
)
def test_severity_follows_trivy(level: str, severity: str) -> None:
    (found,) = check.parse_report(
        output([target(failures=[misconfiguration(Severity=level)])]), "/nowhere"
    )[0]
    assert found["severity"] == severity


def test_a_check_that_did_not_fail_is_not_a_finding() -> None:
    results = [target(failures=[misconfiguration(Status="PASS"), misconfiguration("DS-0002")])]
    findings, _ = check.parse_report(output(results), "/nowhere")
    assert [f["rule_id"] for f in findings] == ["DS-0002"]


def test_no_results_means_nothing_was_examined() -> None:
    assert check.parse_report(output(None), "/nowhere") == ([], {})


def test_a_line_outside_the_file_is_left_out_of_the_finding() -> None:
    cause = {"StartLine": 0, "EndLine": 0}
    (found,) = check.parse_report(
        output([target("main.tf", "terraform", [misconfiguration(CauseMetadata=cause)])]),
        "/nowhere",
    )[0]
    assert "span" not in found


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[]",
        b'{"SchemaVersion": 1, "Results": []}',
        b'{"SchemaVersion": 2, "Results": "x"}',
        b'{"SchemaVersion": 2, "Results": [{"Class": "secret", "Target": "a", "Type": "t"}]}',
        b'{"SchemaVersion": 2, "Results": [{"Class": "config", "Type": "dockerfile"}]}',
        b'{"SchemaVersion": 2, "Results": [{"Class": "config", "Target": "a", "Type": "d",'
        b' "Misconfigurations": [{"ID": "DS-1"}]}]}',
    ],
)
def test_unexpected_output_is_refused(raw: bytes) -> None:
    with pytest.raises(CheckError):
        check.parse_report(raw, "/nowhere")


# ---- through the host, with a synthetic tool ---------------------------------------------


def fake(version: str = "0.76.2", code: int = 0, body: bytes | None = None) -> str:
    return f"""
args = sys.argv[1:]
if args == ["--version"]:
    print("Version: {version}")
elif args[:1] == ["config"]:
    for flag in ("--skip-check-update", "--disable-telemetry"):
        assert flag in args, flag
    for flag in ("--config", "--ignorefile"):
        assert args[args.index(flag) + 1] == "", flag
    assert "**/node_modules" in args[args.index("--skip-dirs") + 1]
    print({(body if body is not None else output([])).decode()!r})
    sys.exit({code})
else:
    sys.exit(9)
"""


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    r.mkdir()
    (r / "Dockerfile").write_text("FROM ubuntu:latest\n")
    return r


@POSIX
def test_containers_iac_reports_findings_coverage_and_provenance(
    tmp_path: Path, repo: Path
) -> None:
    results = [
        target(failures=[misconfiguration()]),
        target("deploy/pod.yaml", "kubernetes"),
    ]
    fake_tool(tmp_path / "bin", "trivy", fake(body=output(results)))
    record = run_key(tmp_path, repo, "security.containers_iac", bin_dir=tmp_path / "bin")
    module = module_of(record)
    assert module.key == "security.containers_iac" and module.status is ModuleStatus.FINDINGS
    assert [(f.rule_id, f.path) for f in module.findings] == [("DS-0001", "Dockerfile")]
    assert module.coverage and (module.coverage.analyzed, module.coverage.unit) == (2, "targets")
    assert "1 dockerfile, 1 kubernetes" in (module.coverage.detail or "")
    assert module.plugin and module.plugin.plugin_id == SECURITY_ID
    assert module.engine_version == "0.76.2"
    assert record.status is RunStatus.PASSED
    assert SOURCE_LINE not in record.model_dump_json()


@POSIX
def test_a_checkout_with_no_container_or_iac_files_is_incomplete(
    tmp_path: Path, repo: Path
) -> None:
    fake_tool(tmp_path / "bin", "trivy", fake())
    module = module_of(run_key(tmp_path, repo, "security.containers_iac", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "no Dockerfile or infrastructure" in module.reason


@POSIX
def test_an_unsupported_major_version_is_incomplete(tmp_path: Path, repo: Path) -> None:
    results = [target(failures=[misconfiguration()])]
    fake_tool(tmp_path / "bin", "trivy", fake(version="1.0.0", body=output(results)))
    module = module_of(run_key(tmp_path, repo, "security.containers_iac", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.INCOMPLETE and not module.findings


@POSIX
def test_a_failing_scan_or_a_changed_report_schema_is_an_error(tmp_path: Path, repo: Path) -> None:
    fake_tool(tmp_path / "bin", "trivy", fake(code=1))
    failed = module_of(run_key(tmp_path, repo, "security.containers_iac", bin_dir=tmp_path / "bin"))
    assert failed.status is ModuleStatus.ERROR
    fake_tool(tmp_path / "bin", "trivy", fake(body=output([], schema=3)))
    changed = module_of(
        run_key(tmp_path, repo, "security.containers_iac", bin_dir=tmp_path / "bin")
    )
    assert changed.status is ModuleStatus.ERROR


@POSIX
def test_paths_limit_the_scan(tmp_path: Path, repo: Path) -> None:
    body = """
args = sys.argv[1:]
if args == ["--version"]:
    print("Version: 0.76.2")
else:
    assert args[-2:] == ["deploy", "Dockerfile"], args
    print('{"SchemaVersion": 2}')
"""
    fake_tool(tmp_path / "bin", "trivy", body)
    module = module_of(
        run_key(
            tmp_path,
            repo,
            "security.containers_iac",
            {"paths": ["deploy", "Dockerfile"]},
            bin_dir=tmp_path / "bin",
        )
    )
    assert module.status is ModuleStatus.INCOMPLETE, "nothing examined"
    assert module.reason is not None and "no Dockerfile" in module.reason


@POSIX
def test_missing_tool_is_incomplete(tmp_path: Path, repo: Path) -> None:
    only = python_only_path(tmp_path / "only-python")
    module = module_of(run_key(tmp_path, repo, "security.containers_iac", search_path=only))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "required tool not found" in module.reason


# ---- through the host, with the real tool --------------------------------------------------

DOCKERFILE = "FROM ubuntu:latest\nRUN apt-get update\nADD . /app\n"
POD = """apiVersion: v1
kind: Pod
metadata: {name: p}
spec:
  containers:
    - name: c
      image: nginx
      securityContext: {privileged: true}
"""


@POSIX
@pytest.mark.skipif(shutil.which("trivy") is None, reason="trivy is not installed")
def test_real_trivy_finds_synthetic_misconfigurations_and_claims_only_what_it_saw(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "deploy").mkdir(parents=True)
    (repo / "node_modules" / "dep").mkdir(parents=True)
    (repo / "Dockerfile").write_text(DOCKERFILE + SOURCE_LINE + "\n")
    (repo / "node_modules" / "dep" / "Dockerfile").write_text(DOCKERFILE)
    (repo / "deploy" / "pod.yaml").write_text(POD)
    (repo / "deploy" / "other.yaml").write_text("name: x\nvalue: 1\n")
    (repo / ".trivyignore").write_text("DS-0001\n")
    record = run_key(tmp_path, repo, "security.containers_iac")
    module = module_of(record)
    assert module.status is ModuleStatus.FINDINGS, module.reason
    found = {(f.path, f.rule_id) for f in module.findings}
    assert ("Dockerfile", "DS-0001") in found, "the target's .trivyignore cannot hide a result"
    assert any(path == "deploy/pod.yaml" for path, _ in found)
    assert not any(path.startswith("node_modules") for path, _ in found)
    assert module.coverage and module.coverage.unit == "targets"
    detail = module.coverage.detail or ""
    assert "dockerfile" in detail and "kubernetes" in detail and "terraform" not in detail
    assert "synthetic-source-line" not in record.model_dump_json()
    assert sorted(p.name for p in repo.iterdir()) == [
        ".trivyignore",
        "Dockerfile",
        "deploy",
        "node_modules",
    ]
