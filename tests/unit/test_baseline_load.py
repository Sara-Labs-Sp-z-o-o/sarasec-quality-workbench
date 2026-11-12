from __future__ import annotations

from pathlib import Path

import pytest
from policy_support import finding, module, record, sealed

from sarasec.baseline import classify
from sarasec.baseline import load as load_mod
from sarasec.baseline.load import BaselineError, load_baseline_file, unusable_reason
from sarasec.findings.models import BaselineRelation


def write(tmp_path: Path, text: str, name: str = "base.json") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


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
