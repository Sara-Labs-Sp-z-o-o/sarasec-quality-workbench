"""Default security bundle: the Trivy configuration check. Fixtures are synthetic."""

from __future__ import annotations

import json
import os
import shutil
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import containers_iac_check as check
import pytest
from _bundle import CheckError
from bundle_support import (
    NO_SANDBOX,
    SECURITY_ID,
    fake_tool,
    module_of,
    python_only_path,
    run_key,
)

from sarasec.findings.models import ModuleStatus, RunStatus

POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)
REAL_TRIVY = pytest.mark.skipif(
    not os.environ.get("SARASEC_WINDOWS_PROBE")
    if sys.platform == "win32"
    else NO_SANDBOX or shutil.which("trivy") is None,
    reason="requires native Windows CI or an installed Trivy with an OS sandbox",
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


def parse(
    raw: bytes, base: str = ".", is_dir: bool = True
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Findings and the examined targets counted by type."""
    misconfigurations, examined = check.parse_report(raw, base, is_dir)
    return check.to_findings(misconfigurations), dict(Counter(kind for _, kind in examined))


def test_a_misconfiguration_keeps_rule_location_severity_and_guidance_but_not_the_source() -> None:
    findings, examined = parse(output([target(failures=[misconfiguration()])]))
    assert examined == {"dockerfile": 1}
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
    findings, examined = parse(output(results))
    assert examined == {"dockerfile": 2, "kubernetes": 1}
    assert "terraform" not in examined, "coverage is never claimed for what was not seen"
    assert len(findings) == 1


@pytest.mark.parametrize(
    ("level", "severity"),
    [("CRITICAL", "critical"), ("HIGH", "high"), ("LOW", "low"), ("UNKNOWN", "medium")],
)
def test_severity_follows_trivy(level: str, severity: str) -> None:
    (found,) = parse(output([target(failures=[misconfiguration(Severity=level)])]))[0]
    assert found["severity"] == severity


def test_a_check_that_did_not_fail_is_not_a_finding() -> None:
    results = [target(failures=[misconfiguration(Status="PASS"), misconfiguration("DS-0002")])]
    assert [f["rule_id"] for f in parse(output(results))[0]] == ["DS-0002"]


def test_no_results_means_nothing_was_examined() -> None:
    assert parse(output(None)) == ([], {})


def test_a_line_outside_the_file_is_left_out_of_the_finding() -> None:
    cause = {"StartLine": 0, "EndLine": 0}
    results = [target("main.tf", "terraform", [misconfiguration(CauseMetadata=cause)])]
    (found,) = parse(output(results))[0]
    assert "span" not in found


@pytest.mark.parametrize(
    ("base", "is_dir", "expected"),
    [
        (".", True, "k8s/pod.yaml"),
        ("deploy", True, "deploy/k8s/pod.yaml"),
        ("deploy/a.yaml", False, "deploy/a.yaml"),
    ],
)
def test_results_are_placed_relative_to_the_path_trivy_was_given(
    base: str, is_dir: bool, expected: str
) -> None:
    target_name = "k8s/pod.yaml" if is_dir else "a.yaml"
    (found,) = parse(
        output([target(target_name, "kubernetes", [misconfiguration()])]), base, is_dir
    )[0]
    assert found["path"] == expected


def test_a_result_that_climbs_out_of_its_path_is_not_placed_in_the_repository() -> None:
    (found,) = parse(output([target("../../x.yaml", "kubernetes", [misconfiguration()])]), "a")[0]
    assert found["path"] == "<outside-repository>"


def test_findings_that_differ_only_by_resource_or_position_keep_distinct_identities() -> None:
    from sarasec.findings.normalizer import fingerprint

    def cause(resource: str | None, line: int) -> dict[str, Any]:
        return {"StartLine": line, "EndLine": line, "Resource": resource}

    failures = [
        misconfiguration("AWS-0086", CauseMetadata=cause("aws_s3_bucket.b", 1)),
        misconfiguration("AWS-0086", CauseMetadata=cause("aws_s3_bucket.c", 4)),
        misconfiguration("DS-0017", CauseMetadata=cause(None, 2)),
        misconfiguration("DS-0017", CauseMetadata=cause(None, 4)),
    ]
    findings, _ = parse(output([target("main.tf", "terraform", failures)]))
    prints = {
        fingerprint(f["rule_id"], f["path"], f.get("symbol"), f["context"], f["message"], "e")
        for f in findings
    }
    assert len(findings) == len(prints) == 4


def test_the_identity_survives_a_line_moving_but_not_a_second_occurrence_vanishing() -> None:
    def prints(first: int, second: int) -> list[str]:
        failures = [
            misconfiguration("DS-0017", CauseMetadata={"StartLine": first, "EndLine": first}),
            misconfiguration("DS-0017", CauseMetadata={"StartLine": second, "EndLine": second}),
        ]
        return [f["context"] for f in parse(output([target(failures=failures)]))[0]]

    assert prints(2, 4) == prints(10, 20)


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
        check.parse_report(raw)


def test_trivy_errors_that_mean_something_was_not_examined_are_read_from_the_log() -> None:
    log = (
        b"2026-01-01T00:00:00Z\tINFO\t[misconfig] Misconfiguration scanning is enabled\n"
        b"2026-01-01T00:00:00Z\tERROR\t[misconfig] Falling back to embedded checks\terr=x\n"
        b"2026-01-01T00:00:00Z\tERROR\t[terraform evaluator] Failed to load module\tmodule=m\n"
    )
    assert check.trivy_errors(log) == ["[terraform evaluator] Failed to load module"]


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
    (repo / "deploy").mkdir()
    (repo / "deploy" / "pod.yaml").write_text("kind: Pod\n")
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
def test_each_path_is_scanned_on_its_own_and_results_are_placed_in_the_repository(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "deploy").mkdir()
    (repo / "deploy" / "pod.yaml").write_text("kind: Pod\n")
    pod = json.dumps(
        output([target("pod.yaml", "kubernetes", [misconfiguration("KSV001")])]).decode()
    )
    docker = json.dumps(output([target(failures=[misconfiguration()])]).decode())
    body = f"""
args = sys.argv[1:]
if args == ["--version"]:
    print("Version: 0.76.2")
else:
    assert args[-1] in ("deploy", "Dockerfile"), args
    print({{"deploy": {pod}, "Dockerfile": {docker}}}[args[-1]])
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
    assert module.status is ModuleStatus.FINDINGS, module.reason
    assert {f.path for f in module.findings} == {"deploy/pod.yaml", "Dockerfile"}
    assert module.coverage and module.coverage.analyzed == 2


@POSIX
def test_a_missing_path_or_one_through_a_symbolic_link_is_an_error(
    tmp_path: Path, repo: Path
) -> None:
    fake_tool(tmp_path / "bin", "trivy", fake())
    (repo / "link").symlink_to(tmp_path)
    for path in ("absent", "link"):
        module = module_of(
            run_key(
                tmp_path,
                repo,
                "security.containers_iac",
                {"paths": [path]},
                bin_dir=tmp_path / "bin",
            )
        )
        assert module.status is ModuleStatus.ERROR, path


@POSIX
def test_a_terraform_file_in_an_examined_module_counts_once(tmp_path: Path, repo: Path) -> None:
    (repo / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
    results = [
        target(".", "terraform"),
        target("main.tf", "terraform", [misconfiguration("AWS-0086", Resource="x")]),
        target(),
    ]
    fake_tool(tmp_path / "bin", "trivy", fake(body=output(results)))
    module = module_of(run_key(tmp_path, repo, "security.containers_iac", bin_dir=tmp_path / "bin"))
    assert module.coverage and module.coverage.analyzed == 2
    assert "1 dockerfile, 1 terraform" in (module.coverage.detail or "")


@POSIX
def test_a_dockerfile_trivy_did_not_recognise_is_named_and_the_result_is_incomplete(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "Dockerfile-prod").write_text("FROM ubuntu:latest\n")
    fake_tool(tmp_path / "bin", "trivy", fake(body=output([target(failures=[misconfiguration()])])))
    module = module_of(run_key(tmp_path, repo, "security.containers_iac", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "not examined by trivy: Dockerfile-prod" in module.reason
    assert len(module.findings) == 1, "what was found is still reported"


@POSIX
def test_a_trivy_error_such_as_an_unloadable_module_is_not_a_pass(
    tmp_path: Path, repo: Path
) -> None:
    log = "2026-01-01T00:00:00Z\\tERROR\\t[terraform evaluator] Failed to load module\\n"
    report = output([target()]).decode()
    body = f"""
args = sys.argv[1:]
if args == ["--version"]:
    print("Version: 0.76.2")
else:
    sys.stderr.write("{log}")
    print({report!r})
"""
    fake_tool(tmp_path / "bin", "trivy", body)
    module = module_of(run_key(tmp_path, repo, "security.containers_iac", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "Failed to load module" in module.reason


@POSIX
def test_an_inline_suppression_comment_is_a_finding_of_its_own(tmp_path: Path, repo: Path) -> None:
    (repo / "Dockerfile").write_text("#trivy:ignore:DS-0001\nFROM ubuntu:latest\n")
    fake_tool(tmp_path / "bin", "trivy", fake(body=output([target()])))
    module = module_of(run_key(tmp_path, repo, "security.containers_iac", bin_dir=tmp_path / "bin"))
    (found,) = module.findings
    assert found.span is not None
    assert (found.rule_id, found.path, found.span.line_start) == (
        "suppression/inline",
        "Dockerfile",
        1,
    )
    assert module.status is ModuleStatus.FINDINGS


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


@REAL_TRIVY
@pytest.mark.security_integration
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
    record = run_key(tmp_path, repo, "security.containers_iac", sandbox=True)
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


TERRAFORM = (
    'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'
    'resource "aws_s3_bucket" "c" {\n  acl = "public-read"\n}\n'
)


@REAL_TRIVY
@pytest.mark.security_integration
def test_real_trivy_with_paths_terraform_resources_and_files_it_cannot_see(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    (repo / "infra").mkdir(parents=True)
    (repo / "k8s").mkdir()
    (repo / "infra" / "main.tf").write_text(TERRAFORM)
    (repo / "k8s" / "pod.yaml").write_text(POD)
    docker = repo / ("-docker" if sys.platform == "win32" else "docker")
    docker.mkdir()
    (docker / "Dockerfile").write_text("#trivy:ignore:DS-0002\n" + DOCKERFILE)
    paths = ["INFRA", "K8S"] if sys.platform == "win32" else ["infra", "k8s"]
    scoped = module_of(
        run_key(tmp_path, repo, "security.containers_iac", {"paths": paths}, sandbox=True)
    )
    assert scoped.status is ModuleStatus.FINDINGS, scoped.reason
    assert {f.path for f in scoped.findings} == {"infra/main.tf", "k8s/pod.yaml"}
    buckets = {f.symbol for f in scoped.findings if f.path == "infra/main.tf"}
    assert buckets == {"aws_s3_bucket.b", "aws_s3_bucket.c"}
    prints = {f.fingerprint for f in scoped.findings}
    assert len(prints) == len(scoped.findings), "no two findings share an identity"
    assert scoped.coverage and "1 terraform" in (scoped.coverage.detail or "")
    assert "dockerfile" not in (scoped.coverage.detail or ""), "outside the chosen paths"
    if sys.platform == "win32":
        (docker / "Dockerfile-prod").write_text("FROM ubuntu:latest\n")
        settings = {"paths": ["-DOCKER"]}
    else:
        (repo / "Dockerfile-prod").write_text("FROM ubuntu:latest\n")
        settings = None
    whole = module_of(run_key(tmp_path, repo, "security.containers_iac", settings, sandbox=True))
    assert whole.status is ModuleStatus.INCOMPLETE
    assert whole.reason is not None and "Dockerfile-prod" in whole.reason
    assert any(f.rule_id == "suppression/inline" for f in whole.findings)
    assert whole.findings, "what was found is kept"


def test_trivy_windows_report_uses_checkout_relative_paths() -> None:
    findings, examined = check.parse_report(
        output([target(r"nested\pod.yaml", "kubernetes", [misconfiguration("KSV001")])]),
        "deploy",
        windows_paths=True,
    )
    assert [finding["path"] for finding in findings] == ["deploy/nested/pod.yaml"]
    assert examined == {("deploy/nested/pod.yaml", "kubernetes")}
    with pytest.raises(CheckError, match="absolute configuration path"):
        check.parse_report(output([target(r"C:\other\pod.yaml")]), windows_paths=True)


@POSIX
def test_dash_prefixed_trivy_scope_audits_unexamined_files(tmp_path: Path, repo: Path) -> None:
    scope = repo / "-infra"
    scope.mkdir()
    (scope / "Dockerfile").write_text(DOCKERFILE)
    (scope / "Dockerfile-prod").write_text(DOCKERFILE)
    fake_tool(tmp_path / "bin", "trivy", fake(body=output([target()])))
    module = module_of(
        run_key(
            tmp_path,
            repo,
            "security.containers_iac",
            {"paths": ["-infra"]},
            bin_dir=tmp_path / "bin",
        )
    )
    assert module.status is ModuleStatus.INCOMPLETE, module
    assert module.reason and "-infra/Dockerfile-prod" in module.reason


def test_a_suppression_deep_in_a_large_module_is_still_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = tmp_path / "infra"
    module.mkdir()
    for number in range(501):
        (module / f"f{number:03d}.tf").write_text('resource "a" "b" {}\n')
    (module / "f500.tf").write_text("#trivy:ignore:AVD-AWS-0086\n")
    monkeypatch.chdir(tmp_path)
    findings, gaps = check.suppressions({("infra", "terraform")})
    assert [f["path"] for f in findings] == ["infra/f500.tf"]
    assert gaps == []


def test_a_suppression_scan_that_stops_early_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = tmp_path / "infra"
    module.mkdir()
    for number in range(5):
        (module / f"f{number}.tf").write_text("\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(check, "MAX_SUPPRESSION_SCANS", 3)
    _, gaps = check.suppressions({("infra", "terraform")})
    assert gaps == ["suppression scan stopped after 3 of 5 files"]


def test_a_file_that_cannot_be_read_for_suppressions_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "Dockerfile").write_bytes(b"FROM ubuntu\n\xff\xfe\n")
    monkeypatch.chdir(tmp_path)
    findings, gaps = check.suppressions({("Dockerfile", "dockerfile")})
    assert findings == []
    assert len(gaps) == 1 and "1 file(s) not scanned for inline suppressions" in gaps[0]


@POSIX
def test_an_unreadable_examined_file_makes_the_result_incomplete(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "Dockerfile").write_bytes(b"FROM ubuntu:latest\n\xff\xfe\n")
    fake_tool(tmp_path / "bin", "trivy", fake(body=output([target()])))
    module = module_of(run_key(tmp_path, repo, "security.containers_iac", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "not scanned for inline suppressions" in module.reason
