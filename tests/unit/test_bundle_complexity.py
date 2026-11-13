"""Default bundle: the complexity check (E-BPR06). Fixtures are synthetic."""

from __future__ import annotations

import ast
import sys
import textwrap
from pathlib import Path

import complexity_check
import pytest
from _bundle import CheckError
from bundle_support import module_of, run_key

from sarasec.findings.models import ModuleStatus

POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)

LIMITS = {"max_cyclomatic": 10, "max_function_lines": 80, "max_nesting": 4}


def fn(source: str) -> ast.FunctionDef:
    node = ast.parse(textwrap.dedent(source)).body[0]
    assert isinstance(node, ast.FunctionDef)
    return node


# ---- measures --------------------------------------------------------------------------


def test_a_straight_line_function_has_complexity_one_and_no_nesting() -> None:
    assert complexity_check.measure(fn("def f(a):\n    return a + 1\n")) == (1, 2, 0)


def test_each_branch_adds_one_to_the_complexity() -> None:
    node = fn(
        """
        def f(a, b, items):
            if a and b or a:          # if + two boolean operands
                pass
            elif b:                   # elif is another if
                pass
            for i in items:           # loop
                pass
            while a:                  # loop
                break
            try:
                pass
            except ValueError:        # handler
                pass
            except (KeyError, TypeError):
                pass
            return [x for x in items if x]  # comprehension + condition
        """
    )
    cyclomatic, _, _ = complexity_check.measure(node)
    assert cyclomatic == 1 + 3 + 1 + 1 + 1 + 2 + 2


def test_match_cases_and_conditional_expressions_count() -> None:
    node = fn(
        """
        def f(a):
            match a:
                case 1:
                    return 1
                case 2:
                    return 2
            return 3 if a else 4
        """
    )
    assert complexity_check.measure(node)[0] == 1 + 2 + 1


def test_a_nested_function_is_measured_on_its_own_and_not_added_to_its_parent() -> None:
    tree = ast.parse(
        textwrap.dedent(
            """
            def outer(a):
                def inner(b):
                    if b:
                        if a:
                            return 1
                    return 0
                return inner

            class K:
                def method(self, x):
                    return x or 1
            """
        )
    )
    by_name = {
        name: complexity_check.measure(node) for name, node in complexity_check.functions(tree)
    }
    assert list(by_name) == ["outer", "outer.<locals>.inner", "K.method"]
    assert by_name["outer"][0] == 1
    assert by_name["outer.<locals>.inner"][0] == 3
    assert by_name["K.method"][0] == 2


def test_nesting_depth_counts_the_deepest_chain_of_blocks() -> None:
    node = fn(
        """
        def f(a, items):
            if a:
                for i in items:
                    with open(i) as h:
                        try:
                            pass
                        finally:
                            pass
            for j in items:
                pass
        """
    )
    assert complexity_check.measure(node)[2] == 4


def test_an_elif_chain_is_one_level_but_an_else_containing_an_if_is_nested() -> None:
    chain = fn(
        """
        def f(a):
            if a == 1:
                return 1
            elif a == 2:
                return 2
            elif a == 3:
                return 3
            elif a == 4:
                return 4
            elif a == 5:
                return 5
            else:
                return 0
        """
    )
    assert complexity_check.measure(chain) == (6, 13, 1)
    nested = fn(
        """
        def f(a):
            if a == 1:
                return 1
            else:
                if a == 2:
                    return 2
                else:
                    if a == 3:
                        return 3
            return 0
        """
    )
    assert complexity_check.measure(nested)[2] == 3


def test_length_includes_decorators() -> None:
    node = fn("@decorator\n@other\ndef f():\n    x = 1\n    return x\n")
    assert complexity_check.measure(node)[1] == 5


def test_severity_rises_with_the_overshoot() -> None:
    assert [complexity_check.severity(v, 10) for v in (11, 19, 20, 29, 30)] == [
        "low",
        "low",
        "medium",
        "medium",
        "high",
    ]


# ---- findings --------------------------------------------------------------------------

BRANCHY = "def f(a):\n" + "".join(f"    if a == {i}:\n        return {i}\n" for i in range(12))


def test_a_function_over_a_limit_is_one_finding_per_measure() -> None:
    found = complexity_check.analyse("m.py", BRANCHY, LIMITS)
    assert [(f["rule_id"], f["severity"], f["symbol"]) for f in found] == [
        ("complexity/cyclomatic", "low", "f")
    ]
    assert found[0]["span"] == {"line_start": 1, "line_end": 25}
    assert "13 exceeds the limit of 10" in found[0]["message"]


def test_the_identity_of_a_finding_does_not_depend_on_the_value() -> None:
    before = complexity_check.analyse("m.py", BRANCHY, LIMITS)[0]
    after = complexity_check.analyse(
        "m.py", BRANCHY + "    if a == 99:\n        return 1\n", LIMITS
    )[0]
    assert before["message"] != after["message"]
    assert before["context"] == after["context"]
    assert before["symbol"] == after["symbol"]


def test_limits_are_per_target() -> None:
    assert complexity_check.analyse("m.py", BRANCHY, {**LIMITS, "max_cyclomatic": 13}) == []
    strict = complexity_check.analyse("m.py", BRANCHY, {**LIMITS, "max_cyclomatic": 4})
    assert [f["severity"] for f in strict] == ["high"]


def test_limit_settings_must_be_positive_integers() -> None:
    for bad in (0, -1, "10", True, 1.5):
        with pytest.raises(CheckError):
            complexity_check.int_option({"max_cyclomatic": bad}, "max_cyclomatic")
    assert complexity_check.int_option({}, "max_nesting") == 4


# ---- through the host ------------------------------------------------------------------


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "ok.py").write_text("def small(a):\n    return a\n")
    (r / "src" / "big.py").write_text(BRANCHY)
    (r / "gen").mkdir()
    (r / "gen" / "gen.py").write_text(BRANCHY.replace("def f", "def generated"))
    return r


@POSIX
def test_the_check_reports_findings_and_files_measured_as_coverage(
    tmp_path: Path, repo: Path
) -> None:
    module = module_of(run_key(tmp_path, repo, "quality.complexity"))
    assert module.status is ModuleStatus.FINDINGS
    assert sorted((f.path, f.symbol) for f in module.findings) == [
        ("gen/gen.py", "generated"),
        ("src/big.py", "f"),
    ]
    assert module.coverage and (module.coverage.analyzed, module.coverage.unit) == (3, "files")


@POSIX
def test_paths_and_exclusions_narrow_what_is_measured(tmp_path: Path, repo: Path) -> None:
    module = module_of(
        run_key(tmp_path, repo, "quality.complexity", {"paths": ["src"], "exclude": ["src/big.py"]})
    )
    assert module.status is ModuleStatus.PASSED
    assert module.coverage and module.coverage.analyzed == 1


@POSIX
def test_a_raised_limit_clears_the_finding(tmp_path: Path, repo: Path) -> None:
    module = module_of(
        run_key(tmp_path, repo, "quality.complexity", {"max_cyclomatic": 20, "exclude": ["gen"]})
    )
    assert module.status is ModuleStatus.PASSED


@POSIX
def test_a_file_that_cannot_be_parsed_makes_the_result_incomplete_and_keeps_findings(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "src" / "broken.py").write_text("def f(:\n")
    module = module_of(run_key(tmp_path, repo, "quality.complexity", {"exclude": ["gen"]}))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "src/broken.py: could not be parsed" in module.reason
    assert [f.symbol for f in module.findings] == ["f"]


@POSIX
def test_no_python_files_is_incomplete_not_clean(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    module = module_of(run_key(tmp_path, empty, "quality.complexity"))
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "no Python files" in module.reason


def snapshot(root: Path) -> list[tuple[str, bytes]]:
    return sorted(
        (p.relative_to(root).as_posix(), p.read_bytes()) for p in root.rglob("*") if p.is_file()
    )


@POSIX
def test_the_target_is_left_unchanged(tmp_path: Path, repo: Path) -> None:
    before = snapshot(repo)
    run_key(tmp_path, repo, "quality.complexity")
    assert snapshot(repo) == before
