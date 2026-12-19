"""Default bundle: TypeScript and ESLint report checks (E-BPR03). Reports are synthetic."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import eslint_check
import pytest
import typescript_check
from _bundle import Artifact, CheckError
from bundle_support import PLUGIN_ID, module_of, run_key

from sarasec.core.planner import PlanStatus
from sarasec.findings.models import ModuleStatus, RunStatus

SYMLINKS = pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")

TSC_FAILED = """\
> demo@1.0.0 typecheck
> tsc --noEmit --pretty false --listFiles

src/app.ts(12,5): error TS2322: Type 'string' is not assignable to type 'number'.
  Types of property 'id' are incompatible.
src/broken.ts(1,9): error TS1005: ';' expected.
error TS6053: File 'missing.ts' not found.
/ci/work/demo/src/app.ts
/ci/work/demo/src/broken.ts
/ci/work/demo/node_modules/typescript/lib/lib.d.ts
/ci/work/demo/node_modules/@types/node/index.d.ts
Version 5.4.2
"""

TSC_CLEAN = "/ci/work/demo/src/app.ts\n/ci/work/demo/src/util.ts\n"

ESLINT_REPORT = [
    {
        "filePath": "/ci/work/demo/src/app.ts",
        "messages": [
            {"ruleId": "no-unused-vars", "severity": 2, "message": "'x' is unused", "line": 3},
            {"ruleId": "semi", "severity": 1, "message": "Missing semicolon", "line": 4},
            {"ruleId": None, "severity": 2, "message": "Parsing error", "line": 1, "fatal": True},
        ],
        "errorCount": 2,
        "warningCount": 1,
    },
    {"filePath": "/ci/work/demo/src/clean.ts", "messages": [], "errorCount": 0, "warningCount": 0},
    {
        "filePath": "/ci/work/demo/dist/out.js",
        "messages": [
            {"ruleId": None, "severity": 1, "message": "File ignored because of a matching rule."}
        ],
        "errorCount": 0,
        "warningCount": 1,
    },
]


def art(text: str | bytes, path: str = "reports/r.txt") -> Artifact:
    data = text.encode() if isinstance(text, str) else text
    return Artifact(path, data, "0" * 64)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "reports").mkdir(parents=True)
    (r / "src").mkdir()
    (r / "src" / "app.ts").write_text("export const x = 1;\n")
    return r


# ---- tsc parsing -----------------------------------------------------------------------


def test_tsc_diagnostics_listing_and_version(tmp_path: Path) -> None:
    findings, listed, version = typescript_check.parse_report(art(TSC_FAILED), str(tmp_path))
    assert [(f["rule_id"], f["severity"], f["path"]) for f in findings] == [
        ("TS2322", "medium", "src/app.ts"),
        ("TS1005", "high", "src/broken.ts"),
        ("TS6053", "medium", "reports/r.txt"),
    ]
    assert findings[0]["span"] == {"line_start": 12}
    assert listed == {"/ci/work/demo/src/app.ts", "/ci/work/demo/src/broken.ts"}
    assert version == "5.4.2"


@pytest.mark.parametrize(
    "text",
    [
        "src/app.ts:12:5 - error TS2322: pretty format is not accepted\n",
        '[{"filePath": "a.ts", "messages": []}]\n',
        "Found 2 errors in 1 file.\n",
    ],
)
def test_tsc_refuses_anything_that_is_not_plain_compiler_output(text: str, tmp_path: Path) -> None:
    with pytest.raises(CheckError, match="not tsc --pretty false output"):
        typescript_check.parse_report(art(text), str(tmp_path))


def test_tsc_listing_paths_may_contain_spaces(tmp_path: Path) -> None:
    _, listed, _ = typescript_check.parse_report(
        art("/Users/Jane Doe/demo/src/a.ts\n"), str(tmp_path)
    )
    assert listed == {"/Users/Jane Doe/demo/src/a.ts"}


# ---- ESLint parsing --------------------------------------------------------------------


def test_eslint_findings_and_linted_files(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.ts").write_text("x\n")
    findings, linted = eslint_check.parse_report(
        art(json.dumps(ESLINT_REPORT), "reports/e.json"), str(tmp_path)
    )
    assert [(f["rule_id"], f["severity"]) for f in findings] == [
        ("no-unused-vars", "medium"),
        ("semi", "low"),
        ("eslint-fatal", "high"),
    ]
    assert {f["path"] for f in findings} == {"src/app.ts"}
    assert len(linted) == 2, "a clean file counts as linted; an ignored file does not"


@pytest.mark.parametrize(
    "raw",
    [
        TSC_FAILED,
        json.dumps([{"code": "F401", "message": "m", "filename": "a.py", "location": {}}]),
        json.dumps({"filePath": "a.ts", "messages": [], "errorCount": 0, "warningCount": 0}),
        json.dumps([{"filePath": "a.ts", "messages": [], "errorCount": True, "warningCount": 0}]),
        json.dumps([{"filePath": "a.ts", "messages": [], "errorCount": 0}]),
        "",
    ],
)
def test_eslint_refuses_anything_that_is_not_an_eslint_report(raw: str, tmp_path: Path) -> None:
    with pytest.raises(CheckError):
        eslint_check.parse_report(art(raw, "reports/e.json"), str(tmp_path))


def test_eslint_message_without_severity_is_refused(tmp_path: Path) -> None:
    bad = [
        {
            "filePath": "a.ts",
            "messages": [{"ruleId": "x", "message": "m", "severity": 3}],
            "errorCount": 0,
            "warningCount": 0,
        }
    ]
    with pytest.raises(CheckError, match="severity"):
        eslint_check.parse_report(art(json.dumps(bad), "e.json"), str(tmp_path))


@pytest.mark.parametrize(
    ("errors", "warnings", "messages"),
    [
        (1, 0, []),  # declares an error it does not list
        (0, 0, [{"ruleId": "x", "severity": 2, "message": "m"}]),  # lists an undeclared error
        (0, 1, [{"ruleId": "x", "severity": 2, "message": "m"}]),  # wrong kind
    ],
)
def test_eslint_counts_must_match_the_listed_messages(
    errors: int, warnings: int, messages: list[dict[str, Any]], tmp_path: Path
) -> None:
    report = [
        {
            "filePath": "src/a.ts",
            "messages": messages,
            "errorCount": errors,
            "warningCount": warnings,
        }
    ]
    with pytest.raises(CheckError, match="incomplete or contradictory"):
        eslint_check.parse_report(art(json.dumps(report), "e.json"), str(tmp_path))


def test_a_contradictory_eslint_report_is_an_error_through_the_host(
    tmp_path: Path, repo: Path
) -> None:
    bad = [{"filePath": "src/app.ts", "messages": [], "errorCount": 1, "warningCount": 0}]
    (repo / "reports" / "e.json").write_text(json.dumps(bad))
    module = module_of(run_key(tmp_path, repo, "quality.eslint", {"reports": ["reports/e.json"]}))
    assert module.status is ModuleStatus.ERROR


# ---- through the host ------------------------------------------------------------------


def write(repo: Path, name: str, text: str) -> None:
    (repo / name).write_text(text)


def settings(*paths: str) -> dict[str, Any]:
    return {"reports": list(paths)}


def test_tsc_report_with_findings_and_provenance(tmp_path: Path, repo: Path) -> None:
    write(repo, "reports/tsc.txt", TSC_FAILED)
    record = run_key(tmp_path, repo, "quality.typescript", settings("reports/tsc.txt"))
    module = module_of(record)
    assert module.status is ModuleStatus.FINDINGS and module.engine_version == "5.4.2"
    assert module.coverage and (module.coverage.analyzed, module.coverage.unit) == (2, "files")
    assert module.plugin and module.plugin.check_id == f"{PLUGIN_ID}/typescript"
    assert record.scanner_versions["tsc-reports"].startswith("sha256:")


def test_clean_tsc_report_with_a_listing_passes(tmp_path: Path, repo: Path) -> None:
    write(repo, "reports/tsc.txt", TSC_CLEAN)
    record = run_key(tmp_path, repo, "quality.typescript", settings("reports/tsc.txt"))
    assert module_of(record).status is ModuleStatus.PASSED and record.status is RunStatus.PASSED


def test_empty_tsc_report_proves_nothing(tmp_path: Path, repo: Path) -> None:
    write(repo, "reports/tsc.txt", "")
    module = module_of(run_key(tmp_path, repo, "quality.typescript", settings("reports/tsc.txt")))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "--listFiles" in module.reason


def test_tsc_diagnostics_without_a_listing_keep_findings_but_are_incomplete(
    tmp_path: Path, repo: Path
) -> None:
    write(repo, "reports/tsc.txt", "src/app.ts(1,1): error TS2322: bad\n")
    module = module_of(run_key(tmp_path, repo, "quality.typescript", settings("reports/tsc.txt")))
    assert module.status is ModuleStatus.INCOMPLETE and len(module.findings) == 1


@pytest.mark.parametrize("key", ["quality.typescript", "quality.eslint"])
def test_no_report_configured_is_incomplete(key: str, tmp_path: Path, repo: Path) -> None:
    module = module_of(run_key(tmp_path, repo, key))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "not configured" in module.reason


@pytest.mark.parametrize("key", ["quality.typescript", "quality.eslint"])
def test_missing_report_is_incomplete(key: str, tmp_path: Path, repo: Path) -> None:
    module = module_of(run_key(tmp_path, repo, key, settings("reports/gone.txt")))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "gone.txt" in module.reason


def test_one_missing_report_among_several_is_not_green(tmp_path: Path, repo: Path) -> None:
    write(repo, "reports/tsc.txt", TSC_CLEAN)
    module = module_of(
        run_key(tmp_path, repo, "quality.typescript", settings("reports/tsc.txt", "reports/b.txt"))
    )
    assert module.status is ModuleStatus.INCOMPLETE


@pytest.mark.parametrize("key", ["quality.typescript", "quality.eslint"])
def test_ingestion_off_means_not_configured(key: str, tmp_path: Path, repo: Path) -> None:
    from bundle_support import manifest, registry_with_bundle

    from sarasec.core.planner import Context, build_plan

    plan = build_plan(
        manifest(key, settings("reports/x"), ingest="off"),
        "0" * 64,
        "p",
        Context.LOCAL,
        registry_with_bundle(tmp_path),
    )
    assert plan.entries[0].status is PlanStatus.NOT_CONFIGURED


def test_eslint_report_through_the_host(tmp_path: Path, repo: Path) -> None:
    write(repo, "reports/eslint.json", json.dumps(ESLINT_REPORT))
    record = run_key(tmp_path, repo, "quality.eslint", settings("reports/eslint.json"))
    module = module_of(record)
    assert module.status is ModuleStatus.FINDINGS and len(module.findings) == 3
    assert module.coverage and module.coverage.analyzed == 2
    assert record.scanner_versions["eslint-reports"].startswith("sha256:")


def test_clean_eslint_report_passes_and_empty_one_does_not(tmp_path: Path, repo: Path) -> None:
    clean = [{"filePath": "src/app.ts", "messages": [], "errorCount": 0, "warningCount": 0}]
    write(repo, "reports/eslint.json", json.dumps(clean))
    ok = module_of(run_key(tmp_path, repo, "quality.eslint", settings("reports/eslint.json")))
    assert ok.status is ModuleStatus.PASSED
    write(repo, "reports/eslint.json", "[]")
    empty = module_of(run_key(tmp_path, repo, "quality.eslint", settings("reports/eslint.json")))
    assert empty.status is ModuleStatus.INCOMPLETE


def test_tsc_output_never_stands_in_for_eslint(tmp_path: Path, repo: Path) -> None:
    write(repo, "reports/tsc.txt", TSC_CLEAN)
    module = module_of(run_key(tmp_path, repo, "quality.eslint", settings("reports/tsc.txt")))
    assert module.status is ModuleStatus.ERROR
    assert module.reason is not None and "not valid JSON" in module.reason


def test_eslint_output_is_not_accepted_as_tsc(tmp_path: Path, repo: Path) -> None:
    write(repo, "reports/eslint.json", json.dumps(ESLINT_REPORT))
    module = module_of(
        run_key(tmp_path, repo, "quality.typescript", settings("reports/eslint.json"))
    )
    assert module.status is ModuleStatus.ERROR


def test_report_digest_follows_the_report_contents(tmp_path: Path, repo: Path) -> None:
    write(repo, "reports/tsc.txt", TSC_CLEAN)
    a = run_key(tmp_path, repo, "quality.typescript", settings("reports/tsc.txt"))
    again = run_key(tmp_path, repo, "quality.typescript", settings("reports/tsc.txt"))
    assert a.report_digest == again.report_digest, "same reports, same digest"
    write(repo, "reports/tsc.txt", TSC_CLEAN + "/ci/work/demo/src/more.ts\n")
    changed = run_key(tmp_path, repo, "quality.typescript", settings("reports/tsc.txt"))
    assert changed.report_digest != a.report_digest


@pytest.mark.parametrize("bad", ["../outside.json", "/etc/hosts", "reports/../../x"])
def test_report_path_outside_the_checkout_is_an_error(bad: str, tmp_path: Path, repo: Path) -> None:
    module = module_of(run_key(tmp_path, repo, "quality.eslint", settings(bad)))
    assert module.status is ModuleStatus.ERROR


@SYMLINKS
def test_symlinked_report_is_an_error(tmp_path: Path, repo: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text("[]")
    (repo / "reports" / "link.json").symlink_to(outside)
    module = module_of(run_key(tmp_path, repo, "quality.eslint", settings("reports/link.json")))
    assert module.status is ModuleStatus.ERROR
    assert module.reason is not None and "symbolic link" in module.reason


def test_hostile_message_text_cannot_inject_terminal_controls(tmp_path: Path, repo: Path) -> None:
    hostile = [
        {
            "filePath": "src/app.ts",
            "messages": [
                {"ruleId": "x", "severity": 2, "message": "\x1b]0;pwned\x07 bad\r\nline", "line": 1}
            ],
            "errorCount": 1,
            "warningCount": 0,
        }
    ]
    write(repo, "reports/e.json", json.dumps(hostile))
    module = module_of(run_key(tmp_path, repo, "quality.eslint", settings("reports/e.json")))
    assert "\x1b" not in module.findings[0].message and "\n" not in module.findings[0].message


def test_tsc_json_imports_do_not_inflate_source_coverage(tmp_path: Path) -> None:
    data = "src/content.json\nC:\\work\\assets\\data.json\n"
    findings, listed, _ = typescript_check.parse_report(art(TSC_CLEAN + data), str(tmp_path))
    assert not findings
    assert listed == {"/ci/work/demo/src/app.ts", "/ci/work/demo/src/util.ts"}
    assert not typescript_check.parse_report(art(data), str(tmp_path))[1]
    with pytest.raises(CheckError):
        typescript_check.parse_report(art("compiler failed: bad file.json"), str(tmp_path))


@pytest.mark.parametrize(
    "message",
    [
        "Could not read tsconfig.json",
        "Could not read src/tsconfig.json",
        "Could not read src/app.ts",
        "C:invalid.json",
        "src/data\tfile.json",
    ],
)
def test_mixed_listing_refuses_failure_text(message: str, tmp_path: Path) -> None:
    with pytest.raises(CheckError, match="not tsc"):
        typescript_check.parse_report(art(TSC_CLEAN + message), str(tmp_path))


def test_json_paths_with_spaces_contribute_no_source_coverage(tmp_path: Path) -> None:
    paths = [
        "./My Project/data.json",
        "assets/data file.json",
        "/Users/Jane Doe/file.json",
        r"C:\My Project\assets\data file.json",
        r"..\data\local.json",
        "data.json",
    ]
    findings, listed, _ = typescript_check.parse_report(
        art("src/app.ts\n" + "\n".join(paths)), str(tmp_path)
    )
    assert not findings and listed == {"src/app.ts"}


def test_mixed_listing_cannot_pass_ingestion(tmp_path: Path, repo: Path) -> None:
    write(repo, "reports/tsc.txt", TSC_CLEAN + "Could not read tsconfig.json\n")
    module = module_of(run_key(tmp_path, repo, "quality.typescript", settings("reports/tsc.txt")))
    assert module.status is ModuleStatus.ERROR
