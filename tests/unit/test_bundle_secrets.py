"""Default security bundle: the TruffleHog check. Every secret here is synthetic."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest
import secrets_check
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
SECRET = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jK5"  # synthetic, never a real credential


def hit(file: str = "leak.py", line: int | None = 3, *, verified: bool = False) -> str:
    located: dict[str, object] = {"file": file}
    if line is not None:
        located["line"] = line
    return json.dumps(
        {
            "SourceMetadata": {"Data": {"Filesystem": located}},
            "DetectorName": "Github",
            "DecoderName": "PLAIN",
            "Verified": verified,
            "Raw": SECRET,
            "RawV2": SECRET,
            "Redacted": SECRET[:8] + "...",
            "SecretParts": {"key": SECRET},
        }
    )


FINISHED = (
    '{"level":"info-0","msg":"finished scanning","chunks":%d,"bytes":75,'
    '"verified_secrets":0,"unverified_secrets":1}'
)


# ---- parsing ---------------------------------------------------------------------------


def test_a_finding_names_the_detector_and_place_but_never_the_secret(tmp_path: Path) -> None:
    (found,) = secrets_check.parse_findings(hit().encode(), str(tmp_path))
    assert found["rule_id"] == "Github" and found["path"] == "leak.py"
    assert found["span"] == {"line_start": 3}
    assert found["severity"] == "high" and found["confidence"] == "medium"
    assert "unverified" in found["message"]
    assert SECRET not in json.dumps(found) and SECRET[:8] not in json.dumps(found)


def test_a_verified_secret_is_critical_and_high_confidence(tmp_path: Path) -> None:
    (found,) = secrets_check.parse_findings(hit(verified=True).encode(), str(tmp_path))
    assert (found["severity"], found["confidence"]) == ("critical", "high")


def test_an_absolute_path_is_mapped_into_the_checkout(tmp_path: Path) -> None:
    (found,) = secrets_check.parse_findings(
        hit(str(tmp_path / "src" / "a.py")).encode(), str(tmp_path)
    )
    assert found["path"] == "src/a.py"


def test_a_path_outside_the_checkout_is_not_invented(tmp_path: Path) -> None:
    (found,) = secrets_check.parse_findings(hit("/elsewhere/a.py").encode(), str(tmp_path))
    assert found["path"] == "<outside-repository>"


def test_a_hit_without_a_line_has_no_span(tmp_path: Path) -> None:
    (found,) = secrets_check.parse_findings(hit(line=None).encode(), str(tmp_path))
    assert "span" not in found


@pytest.mark.parametrize(
    "raw",
    [b"not json", b"[]", b'{"DetectorName": "X"}', b'{"DetectorName": 1, "SourceMetadata": {}}'],
)
def test_unexpected_output_is_refused(raw: bytes, tmp_path: Path) -> None:
    with pytest.raises(CheckError):
        secrets_check.parse_findings(raw, str(tmp_path))


def test_the_scanned_chunk_count_comes_from_the_finished_line() -> None:
    log = b'{"msg":"running source"}\n' + (FINISHED % 12).encode() + b"\n"
    assert secrets_check.scanned_chunks(log) == 12
    assert secrets_check.scanned_chunks(b'{"msg":"running source"}\n') is None
    assert secrets_check.scanned_chunks(b'finished scanning {"chunks": true}') is None


def test_the_version_is_read_from_either_stream() -> None:
    assert secrets_check.tool_version(b"", b"trufflehog 3.99.8\n") == (3, "3.99.8")
    assert secrets_check.tool_version(b"trufflehog 4.0.0\n", b"") == (4, "4.0.0")
    assert secrets_check.tool_version(b"hello", b"") is None


# ---- through the host, with a synthetic tool ---------------------------------------------


def fake(version: str = "3.99.8", chunks: int = 2, exit_code: int = 0, hits: bool = True) -> str:
    out = hit() if hits else ""
    return f"""
args = sys.argv[1:]
if args == ["--version"]:
    print("trufflehog {version}", file=sys.stderr)
elif args[:1] == ["filesystem"]:
    assert "--no-verification" in args and "--no-update" in args and "--json" in args
    print({out!r})
    print({FINISHED % chunks!r}, file=sys.stderr)
    sys.exit({exit_code})
else:
    sys.exit(9)
"""


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    r.mkdir()
    (r / "leak.py").write_text(f'TOKEN = "{SECRET}"\n')
    return r


@POSIX
def test_secrets_check_reports_findings_coverage_and_never_the_value(
    tmp_path: Path, repo: Path
) -> None:
    fake_tool(tmp_path / "bin", "trufflehog", fake())
    record = run_key(tmp_path, repo, "security.secrets", bin_dir=tmp_path / "bin")
    module = module_of(record)
    assert module.key == "security.secrets" and module.status is ModuleStatus.FINDINGS
    assert [(f.rule_id, f.path) for f in module.findings] == [("Github", "leak.py")]
    assert module.coverage and (module.coverage.analyzed, module.coverage.unit) == (2, "chunks")
    assert module.engine == f"{SECURITY_ID}/secrets" and module.engine_version == "3.99.8"
    assert module.plugin and module.plugin.plugin_id == SECURITY_ID
    assert record.status is RunStatus.PASSED, "audit findings do not make the run incomplete"
    assert SECRET not in record.model_dump_json(), "the report must never hold the secret"


@POSIX
def test_a_scan_of_nothing_is_incomplete(tmp_path: Path, repo: Path) -> None:
    fake_tool(tmp_path / "bin", "trufflehog", fake(chunks=0, hits=False))
    module = module_of(run_key(tmp_path, repo, "security.secrets", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "scanned nothing" in module.reason


@POSIX
def test_a_log_without_a_summary_is_an_error(tmp_path: Path, repo: Path) -> None:
    body = fake().replace(f"print({FINISHED % 2!r}, file=sys.stderr)", "pass")
    fake_tool(tmp_path / "bin", "trufflehog", body)
    module = module_of(run_key(tmp_path, repo, "security.secrets", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.ERROR


@POSIX
def test_an_unsupported_major_version_is_incomplete(tmp_path: Path, repo: Path) -> None:
    fake_tool(tmp_path / "bin", "trufflehog", fake(version="4.0.0"))
    module = module_of(run_key(tmp_path, repo, "security.secrets", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "not supported" in module.reason
    assert not module.findings


@POSIX
def test_a_failing_scan_is_an_error_not_a_pass(tmp_path: Path, repo: Path) -> None:
    fake_tool(tmp_path / "bin", "trufflehog", fake(exit_code=3))
    module = module_of(run_key(tmp_path, repo, "security.secrets", bin_dir=tmp_path / "bin"))
    assert module.status is ModuleStatus.ERROR
    assert SECRET not in (module.reason or "")


@POSIX
def test_missing_tool_is_incomplete(tmp_path: Path, repo: Path) -> None:
    only = python_only_path(tmp_path / "only-python")
    module = module_of(run_key(tmp_path, repo, "security.secrets", search_path=only))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "required tool not found" in module.reason


@POSIX
def test_unsafe_path_setting_is_refused(tmp_path: Path, repo: Path) -> None:
    fake_tool(tmp_path / "bin", "trufflehog", fake())
    module = module_of(
        run_key(
            tmp_path, repo, "security.secrets", {"paths": ["../outside"]}, bin_dir=tmp_path / "bin"
        )
    )
    assert module.status is ModuleStatus.ERROR
    assert module.reason is not None and "leave the repository" in module.reason


# ---- through the host, with the real tool --------------------------------------------------


@pytest.mark.skipif(NO_SANDBOX and sys.platform != "win32", reason="requires an OS sandbox")
@pytest.mark.skipif(
    sys.platform == "win32" and not os.environ.get("SARASEC_WINDOWS_PROBE"),
    reason="requires native Windows AppContainer tests",
)
@pytest.mark.security_integration
@pytest.mark.skipif(
    sys.platform != "win32" and shutil.which("trufflehog") is None,
    reason="trufflehog is not installed",
)
def test_real_trufflehog_finds_a_synthetic_token_and_the_report_never_holds_it(
    tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (repo / "ok.py").write_text("x = 1\n")
    if sys.platform == "win32":
        (repo / "trufflehog.exe").write_bytes(b"checkout executable must not be launched")
        monkeypatch.chdir(repo)
    record = run_key(tmp_path, repo, "security.secrets", sandbox=True)
    module = module_of(record)
    assert module.status is ModuleStatus.FINDINGS, module.reason
    assert {(f.rule_id, f.path) for f in module.findings} == {("Github", "leak.py")}
    assert module.coverage and module.coverage.analyzed >= 1
    assert SECRET not in record.model_dump_json()
    assert SECRET[:12] not in record.model_dump_json()


def test_staged_secrets_refuses_a_missing_selected_path(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repo)
    monkeypatch.setenv("SARASEC_WINDOWS_TRUFFLEHOG", "must-not-run.exe")
    result = secrets_check.run({"paths": ["leak.py", ".mypy_cache"]})
    assert result.analyzed == 0
    assert result.detail and "missing from the staged Windows checkout" in result.detail
