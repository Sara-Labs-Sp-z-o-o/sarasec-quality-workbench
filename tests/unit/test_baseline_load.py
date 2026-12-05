from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from policy_support import finding, module, record, sealed

from sarasec.baseline import classify
from sarasec.baseline import load as load_mod
from sarasec.baseline.load import BaselineError, load_baseline_file, unusable_reason, verified
from sarasec.findings.models import BaselineRelation


def write(tmp_path: Path, text: str, name: str = "base.json") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.parametrize("line", ["R100\tother.py\tmoved.py", "R100\told.py\tother.py"])
def test_comparison_files_refuse_conflicting_renames(tmp_path: Path, line: str) -> None:
    diff = write(
        tmp_path,
        "diff --git a/old.py b/moved.py\nsimilarity index 100%\n"
        "rename from old.py\nrename to moved.py\n",
        "change.diff",
    )
    renames = write(tmp_path, line + "\n", "renames.txt")
    with pytest.raises(BaselineError, match="diff and rename list"):
        load_mod.load_comparison_files(diff, renames)
    renames.write_text("R100\told.py\tmoved.py\nR100\tfrom.py\tto.py\n", encoding="utf-8")
    assert load_mod.load_comparison_files(diff, renames).renames == {
        "moved.py": "old.py",
        "to.py": "from.py",
    }


def test_rename_list_is_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(load_mod, "MAX_RENAME_BYTES", 16)
    names = write(tmp_path, "x" * 17, "renames.txt")
    with pytest.raises(BaselineError, match="rename list is larger than 16 bytes"):
        load_mod.load_comparison_files(None, names)


@pytest.mark.parametrize(
    ("header", "source"),
    [('"a/src\\\\old.py"', '"src\\\\old.py"'), ("a/unrelated.py", "old.py")],
)
def test_comparison_diff_requires_canonical_consistent_rename_paths(
    tmp_path: Path, header: str, source: str
) -> None:
    diff = write(
        tmp_path,
        f"diff --git {header} b/moved.py\nsimilarity index 100%\n"
        f"rename from {source}\nrename to moved.py\n",
        "change.diff",
    )
    with pytest.raises(BaselineError, match="could not be read reliably"):
        load_mod.load_comparison_files(diff, None)


@pytest.mark.parametrize(
    "kind", ["truncated", "colored", "utf16", "undecodable_path", "undecodable_quoted_path"]
)
def test_comparison_files_reject_unreliable_patches(tmp_path: Path, kind: str) -> None:
    diff = tmp_path / "change.diff"
    header = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n"
    if kind == "truncated":
        patch = header.encode()
    elif kind == "colored":
        patch = ("\x1b[1m" + header + "-old\n+new\n\x1b[0m").encode()
    elif kind == "utf16":
        patch = (header + "-old\n+new\n").encode("utf-16")
    elif kind == "undecodable_path":
        patch = header.replace("a.py", "aé.py").encode("latin-1") + b"-old\n+new\n"
    else:
        patch = header.replace("a/a.py", '"a/aé.py"').encode("latin-1") + b"-old\n+new\n"
    diff.write_bytes(patch)
    with pytest.raises(BaselineError, match="could not be read reliably"):
        load_mod.load_comparison_files(diff, None)


def test_comparison_files_map_a_git_hunk_with_non_utf8_source_bytes(tmp_path: Path) -> None:
    diff = tmp_path / "change.diff"
    diff.write_bytes(
        b"diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n"
        b"@@ -1 +1 @@ caf\xe9\n-old caf\xe9\n+new caf\xe8\n"
    )
    line_map = load_mod.load_comparison_files(diff, None).lines
    assert line_map is not None and line_map.base_to_head("a.txt", 1) is None
    assert line_map.base_to_head("a.txt", 2) == 2


def test_a_named_pipe_is_refused_as_comparison_input(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("FIFOs are POSIX only")
    path = tmp_path / "pipe"
    os.mkfifo(path)
    with pytest.raises(BaselineError, match="regular file"):
        load_mod.load_comparison_files(path, None)


def test_an_exported_report_loads_back_unchanged(tmp_path: Path) -> None:
    run = sealed(record(module(findings=(finding("x"),))))
    path = write(tmp_path, run.model_dump_json())
    assert load_baseline_file(path) == run


def test_a_classified_report_still_verifies_against_its_scan_digest(tmp_path: Path) -> None:
    base = sealed(record(module(findings=(finding("x"),))))
    head = sealed(record(module(findings=(finding("x"), finding("y", line=8)))))
    classified = classify(head, base).record
    assert {f.baseline_relation for f in classified.findings} == {
        BaselineRelation.EXISTING,
        BaselineRelation.NEW,
    }
    assert load_baseline_file(write(tmp_path, classified.model_dump_json())) == classified


def test_an_edited_report_is_refused(tmp_path: Path) -> None:
    run = sealed(record(module(findings=(finding("x", message="line too long"),))))
    text = run.model_dump_json().replace("line too long", "all fine")
    with pytest.raises(BaselineError, match="does not match its report digest"):
        load_baseline_file(write(tmp_path, text))


def test_a_scanner_version_edit_is_refused(tmp_path: Path) -> None:
    run = sealed(record(module(findings=(finding("x"),), version="1.0")))
    text = run.model_dump_json().replace('"engine_version":"1.0"', '"engine_version":"9.9"', 1)
    with pytest.raises(BaselineError, match="report digest"):
        load_baseline_file(write(tmp_path, text))


@pytest.mark.parametrize("text", ["", "not json", "[]", '{"run_id": "r"}'])
def test_something_that_is_not_a_report_is_refused(tmp_path: Path, text: str) -> None:
    with pytest.raises(BaselineError, match="not a sarasec run report"):
        load_baseline_file(write(tmp_path, text))


def test_a_missing_file_is_refused(tmp_path: Path) -> None:
    with pytest.raises(BaselineError, match="cannot read baseline"):
        load_baseline_file(tmp_path / "missing.json")


def test_an_oversized_file_is_refused_before_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(load_mod, "MAX_BASELINE_BYTES", 10)
    with pytest.raises(BaselineError, match="larger than"):
        load_baseline_file(write(tmp_path, "x" * 11))


def test_the_baseline_must_describe_the_base_revision() -> None:
    head = record(head="h" * 40, base="b" * 40)
    assert unusable_reason(record(head="b" * 40), head) is None
    assert "not the base revision" in (unusable_reason(record(head="c" * 40), head) or "")


def test_revisions_that_are_not_recorded_make_the_baseline_unusable() -> None:
    head = record(base="b" * 40)
    assert "does not record" in (unusable_reason(record(head=None), head) or "")
    assert "--base" in (unusable_reason(record(head="b" * 40), record(base=None)) or "")


@pytest.mark.parametrize(
    "other", [record(target="t2", head="b" * 40), record(repository="o/other", head="b" * 40)]
)
def test_a_baseline_for_another_target_is_an_error(other) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(BaselineError, match="not o/r / t1"):
        unusable_reason(other, record(base="b" * 40))


def _sealed_json() -> str:
    return sealed(record(module(findings=(finding("x"),)))).model_dump_json()


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('"head_sha":"' + "h" * 40 + '"', '"head_sha":"' + "c" * 40 + '"'),
        ('"base_sha":"' + "b" * 40 + '"', '"base_sha":"' + "c" * 40 + '"'),
        ('"target_id":"t1"', '"target_id":"t2"'),
        ('"repository":"o/r"', '"repository":"o/other"'),
        ('"context":"pull_request"', '"context":"local"'),
        ('"profile":"standard"', '"profile":"fast"'),
    ],
)
def test_editing_the_identity_a_report_claims_is_refused(
    tmp_path: Path, old: str, new: str
) -> None:
    text = _sealed_json()
    assert old in text
    with pytest.raises(BaselineError, match="identity does not match its integrity seal"):
        load_baseline_file(write(tmp_path, text.replace(old, new, 1)))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('"plan_digest":"' + "p" * 64 + '"', '"plan_digest":"' + "q" * 64 + '"'),
        ('"manifest_digest":"' + "m" * 64 + '"', '"manifest_digest":"' + "n" * 64 + '"'),
    ],
)
def test_editing_the_plan_or_manifest_digest_is_refused(tmp_path: Path, old: str, new: str) -> None:
    text = _sealed_json()
    with pytest.raises(BaselineError, match="report digest"):
        load_baseline_file(write(tmp_path, text.replace(old, new, 1)))


def test_a_report_without_a_seal_is_refused_with_how_to_fix_it(tmp_path: Path) -> None:
    unsealed = record(module(findings=(finding("x"),)))
    from sarasec.core.runner import recompute_report_digest

    unsealed = unsealed.model_copy(update={"report_digest": recompute_report_digest(unsealed)})
    with pytest.raises(BaselineError, match="no integrity seal .* regenerate it"):
        load_baseline_file(write(tmp_path, unsealed.model_dump_json()))


def test_a_forged_seal_value_is_refused(tmp_path: Path) -> None:
    text = _sealed_json().replace('"integrity":"v1:', '"integrity":"v2:', 1)
    with pytest.raises(BaselineError, match="integrity seal"):
        load_baseline_file(write(tmp_path, text))


def test_evaluation_keeps_the_seal_so_a_judged_report_still_verifies() -> None:
    from datetime import date

    from sarasec.config.schema import Manifest
    from sarasec.policy import evaluate

    m = Manifest.model_validate(
        {
            "schema_version": 1,
            "target": {"id": "t1", "repository": "o/r", "languages": ["python"]},
        }
    )
    head = sealed(record(module(findings=(finding("x"),))))
    judged = evaluate(head, m, today=date(2026, 2, 1))
    assert judged.integrity == head.integrity
    assert verified(judged) == judged
