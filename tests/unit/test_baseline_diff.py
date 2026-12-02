from __future__ import annotations

import pytest
from policy_support import finding, fp_of, module, plugin, record

from sarasec.baseline import classify, parse_renames
from sarasec.findings.models import BaselineRelation, ModuleStatus, Severity

NEW, REGRESSED, EXISTING, UNCLASSIFIED = (
    BaselineRelation.NEW,
    BaselineRelation.REGRESSED,
    BaselineRelation.EXISTING,
    BaselineRelation.UNCLASSIFIED,
)


def relations(result) -> dict[str, BaselineRelation]:  # type: ignore[no-untyped-def]
    return {f.finding_id: f.baseline_relation for f in result.record.findings}


def test_same_fingerprint_is_existing_and_a_new_one_is_new() -> None:
    base = record(module(findings=(finding("old"),)))
    head = record(module(findings=(finding("old"), finding("fresh", line=9))))
    result = classify(head, base)
    assert relations(result) == {"F-old": EXISTING, "F-fresh": NEW}
    assert result.resolved == ()


def test_a_line_move_does_not_change_identity() -> None:
    base = record(module(findings=(finding("old", line=3),)))
    head = record(module(findings=(finding("old", line=40),)))
    assert relations(classify(head, base)) == {"F-old": EXISTING}


def test_higher_severity_than_the_baseline_is_a_regression() -> None:
    base = record(module(findings=(finding("x", severity=Severity.LOW),)))
    head = record(module(findings=(finding("x", severity=Severity.HIGH),)))
    assert relations(classify(head, base)) == {"F-x": REGRESSED}


def test_lower_severity_than_the_baseline_stays_existing() -> None:
    base = record(module(findings=(finding("x", severity=Severity.HIGH),)))
    head = record(module(findings=(finding("x", severity=Severity.LOW),)))
    assert relations(classify(head, base)) == {"F-x": EXISTING}


def test_findings_gone_from_a_completed_module_are_resolved() -> None:
    base = record(module(findings=(finding("gone"), finding("kept", line=7))))
    head = record(module(findings=(finding("kept", line=7),)))
    result = classify(head, base)
    assert [r.finding.finding_id for r in result.resolved] == ["F-gone"]
    assert result.resolved[0].module == "quality.ruff"


def test_a_head_module_that_did_not_complete_resolves_nothing() -> None:
    base = record(module(findings=(finding("gone"),)))
    head = record(module(status=ModuleStatus.INCOMPLETE, analyzed=0, reason="no files"))
    result = classify(head, base)
    assert result.resolved == ()
    assert [m.compatible for m in result.modules] == [False]


def test_a_renamed_file_keeps_its_debt_when_the_rename_is_known() -> None:
    base = record(module(findings=(finding("old", path="src/old.py", symbol="f"),)))
    head = record(module(findings=(finding("new", path="src/new.py", symbol="f"),)))
    assert relations(classify(head, base)) == {"F-new": NEW}
    result = classify(head, base, renames={"src/new.py": "src/old.py"})
    assert relations(result) == {"F-new": EXISTING}
    assert result.resolved == ()


def test_a_rename_does_not_hide_a_different_finding() -> None:
    base = record(module(findings=(finding("old", path="src/old.py", rule="E501"),)))
    other_rule = finding("new", path="src/new.py", rule="F401")
    other_text = finding("new2", path="src/new.py", message="another message", line=8)
    result = classify(
        record(module(findings=(other_rule, other_text))),
        base,
        renames={"src/new.py": "src/old.py"},
    )
    assert set(relations(result).values()) == {NEW}
    assert [r.finding.finding_id for r in result.resolved] == ["F-old"]


def test_one_base_finding_can_only_be_claimed_once() -> None:
    base = record(module(findings=(finding("old", path="src/old.py"),)))
    head = record(
        module(
            findings=(
                finding("n1", path="src/new.py", line=1),
                finding("n2", path="src/new.py", line=2),
            )
        )
    )
    result = classify(head, base, renames={"src/new.py": "src/old.py"})
    assert relations(result) == {"F-n1": EXISTING, "F-n2": NEW}


@pytest.mark.parametrize(
    ("base_module", "expected"),
    [
        (module(version="0.9"), "engine version changed"),
        (module(engine="other"), "engine changed"),
        (module(unit="lines"), "coverage unit changed"),
        (module(status=ModuleStatus.ERROR, analyzed=0, reason="boom"), "is error"),
        (module(status=ModuleStatus.INCOMPLETE, analyzed=0), "is incomplete"),
        (module(key="quality.mypy"), "no result for this module"),
        (module(provenance=plugin()), "different implementation"),
    ],
)
def test_an_incomparable_baseline_leaves_findings_unclassified(base_module, expected) -> None:  # type: ignore[no-untyped-def]
    head = record(module(findings=(finding("x"),)))
    result = classify(head, record(base_module))
    assert relations(result) == {"F-x": UNCLASSIFIED}
    assert result.resolved == ()
    assert expected in (result.modules[0].reason or "")


@pytest.mark.parametrize(
    "field",
    ["plugin_version", "package_digest", "config_digest", "check_id", "plugin_id"],
)
def test_plugin_package_or_config_drift_blocks_comparison(field: str) -> None:
    head = record(module(findings=(finding("x"),), provenance=plugin()))
    base = record(module(findings=(finding("x"),), provenance=plugin(**{field: "other"})))
    result = classify(head, base)
    assert relations(result) == {"F-x": UNCLASSIFIED}
    assert field.replace("_", " ") in (result.modules[0].reason or "")


def test_identical_plugin_provenance_compares() -> None:
    head = record(module(findings=(finding("x"),), provenance=plugin()))
    base = record(module(findings=(finding("x"),), provenance=plugin()))
    assert relations(classify(head, base)) == {"F-x": EXISTING}


def test_no_baseline_or_an_untrusted_one_classifies_nothing() -> None:
    head = record(module(findings=(finding("x"),)))
    assert relations(classify(head, None)) == {"F-x": UNCLASSIFIED}
    trusted_looking = record(module(findings=(finding("x"),)))
    result = classify(head, trusted_looking, unusable_reason="baseline is not the base revision")
    assert relations(result) == {"F-x": UNCLASSIFIED}
    assert result.modules[0].reason == "baseline is not the base revision"


def test_modules_compare_independently() -> None:
    base = record(
        module(findings=(finding("a"),)),
        module("quality.mypy", findings=(finding("m"),), engine="mypy", version="1.0"),
    )
    head = record(
        module(findings=(finding("a"),)),
        module("quality.mypy", findings=(finding("m"),), engine="mypy", version="2.0"),
    )
    result = classify(head, base)
    assert relations(result) == {"F-a": EXISTING, "F-m": UNCLASSIFIED}


def test_classification_does_not_touch_the_scan_evidence() -> None:
    base = record(module(findings=(finding("x"),)))
    head = record(module(findings=(finding("x"),)))
    result = classify(head, base)
    assert result.record.report_digest == head.report_digest
    assert head.findings[0].baseline_relation is UNCLASSIFIED


def test_parse_renames_reads_only_rename_lines() -> None:
    text = "\n".join(
        [
            "M\tsrc/keep.py",
            "R100\tsrc/old.py\tsrc/new.py",
            "R087\tdocs/a.md\tdocs/b.md",
            "C100\tsrc/copy_a.py\tsrc/copy_b.py",
            "R100\t../escape.py\tsrc/x.py",
            'R100\t"quoted\\303.py"\tsrc/q.py',
            "R100\tsrc/same.py\tsrc/same.py",
            "Rxx\tsrc/a.py\tsrc/b.py",
            "R100\tonly-two-fields",
        ]
    )
    assert parse_renames(text) == {"src/new.py": "src/old.py", "docs/b.md": "docs/a.md"}


def test_parse_renames_never_returns_unsafe_paths() -> None:
    mapping = parse_renames("R100\tsrc/a.py\t/etc/passwd\nR100\t/abs/a.py\tsrc/b.py\n")
    assert mapping == {}


def test_quoted_rename_paths_match_existing_debt() -> None:
    mapping = parse_renames('R100\t"caf\\303\\251.py"\t"m\\303\\270ved.py"\n')
    assert mapping == {"møved.py": "café.py"}
    base = record(module(findings=(finding("old", path="café.py"),)))
    head = record(module(findings=(finding("new", path="møved.py"),)))
    assert relations(classify(head, base, renames=mapping)) == {"F-new": EXISTING}


@pytest.mark.parametrize("altered", ["base", "head"])
def test_lossy_paths_do_not_establish_a_rename(altered: str) -> None:
    old = finding("old", path="café.py")
    new = finding("new", path="møved.py")
    item = old if altered == "base" else new
    aliased = item.model_copy(
        update={"provenance": ({**item.provenance[0], "path_preserved": False},)}
    )
    if altered == "base":
        old = aliased
    else:
        new = aliased
    result = classify(
        record(module(findings=(new,))),
        record(module(findings=(old,))),
        renames={"møved.py": "café.py"},
    )
    assert relations(result) == {"F-new": NEW}


def test_ambiguous_or_unrepresentable_renames_are_ignored() -> None:
    text = "\n".join(
        [
            "R100\told.py\tfirst.py",
            "R100\told.py\tsecond.py",
            "R100\tother.py\tsecond.py",
            "R103\tinvalid.py\tunsupported.py",
            'R100\t"ambiguous\\\\name.py"\tvalid.py',
            'R100\t"invalid\udce9.py"\tfallback.py',
            'R100\t"./noncanonical.py"\tvalid.py',
            "R100\tstandalone.py\tnew.py",
        ]
    )
    assert parse_renames(text) == {"new.py": "standalone.py"}


def test_an_added_occurrence_of_a_known_finding_is_a_regression() -> None:
    base = record(module(findings=(finding("x", occurrences=1),)))
    head = record(module(findings=(finding("x", occurrences=2),)))
    result = classify(head, base)
    assert relations(result) == {"F-x": REGRESSED}
    assert "occurrences rose from 1 to 2" in next(iter(result.regressions.values()))


def test_moved_or_removed_occurrences_do_not_regress() -> None:
    base = record(module(findings=(finding("x", occurrences=2, line=3),)))
    assert relations(
        classify(record(module(findings=(finding("x", occurrences=2, line=90),))), base)
    ) == {"F-x": EXISTING}
    assert relations(classify(record(module(findings=(finding("x", occurrences=1),))), base)) == {
        "F-x": EXISTING
    }


def test_an_added_occurrence_follows_a_rename_too() -> None:
    base = record(module(findings=(finding("old", path="src/old.py", occurrences=1),)))
    head = record(module(findings=(finding("new", path="src/new.py", occurrences=2),)))
    result = classify(head, base, renames={"src/new.py": "src/old.py"})
    assert relations(result) == {"F-new": REGRESSED}


def test_real_normalization_keeps_every_occurrence_for_comparison() -> None:
    from sarasec.findings.models import Confidence, RawFinding, Span
    from sarasec.findings.normalizer import normalize_findings

    def scan(*lines: int):  # type: ignore[no-untyped-def]
        raw = [
            RawFinding(
                rule_id="E501",
                category="lint",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                path="src/a.py",
                message="line too long",
                span=Span(line_start=n),
            )
            for n in lines
        ]
        found = tuple(normalize_findings(raw, engine="ruff", engine_version="1.0", seen_at="t"))
        return record(module(findings=found))

    before, after = scan(3), scan(3, 40)
    assert len(before.findings) == 1 and len(after.findings) == 1, "merged into one fingerprint"
    assert relations(classify(after, before)) == {after.findings[0].finding_id: REGRESSED}
    assert relations(classify(scan(10), before)) == {before.findings[0].finding_id: EXISTING}


def occ(path: str, *lines: int, fp: str = "x"):  # type: ignore[no-untyped-def]
    f = finding(fp, path=path, line=lines[0], occurrences=1)
    prov = tuple({"engine": "ruff", "source_diagnostic_id": None, "line": n} for n in lines)
    return f.model_copy(update={"provenance": prov})


def test_a_replaced_occurrence_with_the_same_count_is_a_regression_given_a_line_diff() -> None:
    from sarasec.baseline import LineMap

    base = record(module(findings=(occ("src/a.py", 10, 30),)))
    head = record(module(findings=(occ("src/a.py", 29, 50),)))
    lines = LineMap(files={"src/a.py": ((10, 1, 9, 0),)})
    result = classify(head, base, lines=lines)
    assert relations(result) == {"F-x": REGRESSED}
    assert "1 occurrence(s) are not on an unchanged baseline line" in next(
        iter(result.regressions.values())
    )


def test_the_same_replacement_is_caught_without_a_diff_when_there_are_several() -> None:
    base = record(module(findings=(occ("src/a.py", 10, 30),)))
    head = record(module(findings=(occ("src/a.py", 29, 50),)))
    result = classify(head, base)
    assert relations(result) == {"F-x": REGRESSED}
    assert "cannot be ruled out" in next(iter(result.regressions.values()))


def test_a_single_occurrence_may_move_without_a_diff_but_not_onto_a_changed_line() -> None:
    from sarasec.baseline import LineMap

    base = record(module(findings=(occ("src/a.py", 10),)))
    head = record(module(findings=(occ("src/a.py", 40),)))
    assert relations(classify(head, base)) == {"F-x": EXISTING}
    edited = LineMap(files={"src/a.py": ((10, 1, 10, 1),)})
    assert relations(classify(head, base, lines=edited)) == {"F-x": REGRESSED}


def test_a_uniform_shift_is_existing_with_or_without_a_diff() -> None:
    from sarasec.baseline import LineMap

    base = record(module(findings=(occ("src/a.py", 10, 30),)))
    head = record(module(findings=(occ("src/a.py", 13, 33),)))
    assert relations(classify(head, base)) == {"F-x": EXISTING}
    lines = LineMap(files={"src/a.py": ((0, 0, 1, 3),)})
    assert relations(classify(head, base, lines=lines)) == {"F-x": EXISTING}


def test_an_edit_between_occurrences_is_existing_with_a_diff_and_cautious_without() -> None:
    from sarasec.baseline import LineMap

    base = record(module(findings=(occ("src/a.py", 10, 30),)))
    head = record(module(findings=(occ("src/a.py", 10, 33),)))
    lines = LineMap(files={"src/a.py": ((20, 0, 21, 3),)})
    assert relations(classify(head, base, lines=lines)) == {"F-x": EXISTING}
    assert relations(classify(head, base)) == {"F-x": REGRESSED}


def test_an_unreliable_diff_fails_closed_even_for_a_single_occurrence() -> None:
    from sarasec.baseline import LineMap

    base = record(module(findings=(occ("src/a.py", 10),)))
    head = record(module(findings=(occ("src/a.py", 12),)))
    result = classify(head, base, lines=LineMap(reliable=False))
    assert relations(result) == {"F-x": REGRESSED}
    assert "could not be read reliably" in next(iter(result.regressions.values()))
    assert ("quality.ruff", fp_of("x")) in result.replaced


def test_a_replacement_is_flagged_but_a_plain_increase_is_not() -> None:
    from sarasec.baseline import LineMap

    base = record(module(findings=(occ("src/a.py", 10),)))
    swapped = classify(
        record(module(findings=(occ("src/a.py", 20),))),
        base,
        lines=LineMap(files={"src/a.py": ((20, 1, 20, 1),)}),
    )
    assert ("quality.ruff", fp_of("x")) in swapped.replaced
    grown = classify(record(module(findings=(occ("src/a.py", 10, 40),))), base, lines=LineMap())
    assert relations(grown) == {"F-x": REGRESSED} and not grown.replaced
    both = classify(
        record(module(findings=(occ("src/a.py", 20, 40),))),
        base,
        lines=LineMap(files={"src/a.py": ((10, 1, 10, 1),)}),
    )
    assert ("quality.ruff", fp_of("x")) in both.replaced


def test_an_unreliable_diff_is_not_trusted() -> None:
    from sarasec.baseline import LineMap

    base = record(module(findings=(occ("src/a.py", 10, 30),)))
    head = record(module(findings=(occ("src/a.py", 10, 33),)))
    lines = LineMap(files={"src/a.py": ((20, 0, 21, 3),)}, reliable=False)
    assert relations(classify(head, base, lines=lines)) == {"F-x": REGRESSED}


def test_unknown_lines_with_several_occurrences_are_cautious() -> None:
    base = record(module(findings=(occ("src/a.py", 10, 30),)))
    head = record(
        module(
            findings=(
                finding("x", occurrences=2).model_copy(
                    update={
                        "provenance": (
                            {"engine": "ruff", "source_diagnostic_id": None, "line": None},
                            {"engine": "ruff", "source_diagnostic_id": None, "line": None},
                        )
                    }
                ),
            )
        )
    )
    assert relations(classify(head, base)) == {"F-x": REGRESSED}


def test_occurrences_follow_a_rename_given_a_diff() -> None:
    from sarasec.baseline import LineMap

    base = record(module(findings=(occ("src/old.py", 10, 30, fp="old"),)))
    head = record(module(findings=(occ("src/new.py", 10, 30, fp="new"),)))
    lines = LineMap(renames={"src/new.py": "src/old.py"})
    result = classify(head, base, renames=lines.renames, lines=lines)
    assert relations(result) == {"F-new": EXISTING}
