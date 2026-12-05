"""Default bundle: the mutation smoke check (E-BPR06). The target project is synthetic."""

from __future__ import annotations

import ast
import os
import shutil
import sys
import textwrap
from pathlib import Path
from typing import Any

import mutation_check as mc
import pytest
from _bundle import CheckError
from bundle_support import module_of, run_key

from sarasec.core.planner import Context
from sarasec.findings.models import ModuleResult, ModuleStatus

POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)
CONTAINMENT = sys.platform.startswith("linux") or sys.platform == "darwin"
# Running the tests of a target needs the processes they start to be found and stopped: a
# guarantee on Linux, best effort on macOS (see _bundle.containment_note). Elsewhere the check
# refuses, tested with the helper in test_bundle_helpers.
NEEDS_PYTHON3 = pytest.mark.skipif(
    shutil.which("python3") is None or not CONTAINMENT,
    reason="needs python3 on PATH and Linux or macOS process containment",
)


def src(text: str) -> str:
    return textwrap.dedent(text).lstrip("\n")


def mutants(source: str) -> list[tuple[str, str | None]]:
    return [(s.description, mc.mutate(source, s.index)) for s in mc.sites_of(source)]


# ---- operators -------------------------------------------------------------------------


def test_each_operator_is_a_numbered_site_in_source_order() -> None:
    source = src(
        """
        def f(a, b):
            if a == b and not a:
                return a + 1
            return True
        """
    )
    assert [s.description for s in mc.sites_of(source)] == [
        "`==` replaced by `!=`",
        "`not` removed",
        "`and` replaced by `or`",
        "`1` replaced by `2`",
        "`+` replaced by `-`",
        "returned value replaced by `None`",
        "`True` replaced by `False`",
        "returned value replaced by `None`",
    ]


def test_applying_a_site_changes_only_that_site() -> None:
    source = "def f(a, b):\n    return a >= b\n"
    by_text = {d: m for d, m in mutants(source)}
    assert by_text["`>=` replaced by `<`"] == "def f(a, b):\n    return a < b\n"
    assert by_text["returned value replaced by `None`"] == "def f(a, b):\n    return None\n"


def test_every_applied_mutant_compiles_and_differs_from_the_original() -> None:
    source = src(
        """
        import os
        LIMIT = 10
        class K:
            def m(self, x, items):
                if x is None or x not in items:
                    return -1
                total = x * 2 - LIMIT
                return total if total > 0 else 0
        """
    )
    for description, text in mutants(source):
        assert text is not None, description
        ast.parse(text)
        assert text != ast.unparse(ast.parse(source)) + "\n", description


def test_docstrings_annotations_asserts_and_marked_lines_are_never_mutated() -> None:
    source = src(
        '''
        def f(a: int = 3, flag: bool = True) -> bool:
            """Returns 1 or True."""
            x: int = 5
            assert a == 3, "a is 3"
            y = a == 3  # pragma: no mutate
            return None
        '''
    )
    assert [(s.line, s.description) for s in mc.sites_of(source)] == [(3, "`5` replaced by `6`")]


def test_a_missing_site_yields_no_mutant() -> None:
    assert mc.mutate("x = 1\n", 5) is None
    assert mc.mutate("def f(:\n", 0) is None


def test_selection_is_deterministic_and_spread_across_files() -> None:
    sites = [mc.Site(i, i + 1, f"d{i}", "op") for i in range(10)]
    per_file = [("a.py", sites[:6]), ("b.py", sites[6:])]
    picked = mc.select(per_file, 4)
    assert [(p, s.index) for p, s in picked] == [("a.py", 0), ("a.py", 2), ("a.py", 5), ("b.py", 7)]
    assert mc.select(per_file, 4) == picked
    assert len(mc.select(per_file, 50)) == 10


def test_the_enclosing_scope_is_the_innermost_function_or_class() -> None:
    source = (
        "class K:\n    def m(self):\n        def inner():\n            return 1\n        return 2\n"
    )
    assert mc.enclosing(source, 4) == "K.m.inner"
    assert mc.enclosing(source, 5) == "K.m"
    assert mc.enclosing(source, 1) == "K"
    assert mc.enclosing("x = 1\n", 1) == ""


# ---- settings --------------------------------------------------------------------------


def test_the_test_command_is_an_argument_list_without_a_shell_or_a_path() -> None:
    assert mc.test_command({"test_command": ["python3", "-m", "pytest", "-q"]})[0] == "python3"
    for bad in ([], [""], ["/usr/bin/python3"], ["./run.sh"], ["bash", "-c", "pytest"], ["sh"]):
        with pytest.raises(CheckError):
            mc.test_command({"test_command": bad})


def test_int_settings_are_bounded() -> None:
    for bad in (0, 201, "5", True):
        with pytest.raises(CheckError):
            mc.int_option({"max_mutants": bad}, "max_mutants", 20, 1, 200)


# ---- the private copy ------------------------------------------------------------------


def test_the_copy_holds_regular_files_only_and_skips_vendored_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    for name in ("a.py", "pkg/b.py", ".git/config", "node_modules/x.js", "__pycache__/a.pyc"):
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text("x\n")
    if sys.platform != "win32":
        (repo / "link.py").symlink_to(repo / "a.py")
    monkeypatch.chdir(repo)
    copy = tmp_path / "copy"
    copy.mkdir()
    mc.copy_checkout(copy)
    assert sorted(p.relative_to(copy).as_posix() for p in copy.rglob("*") if p.is_file()) == [
        "a.py",
        "pkg/b.py",
    ]


def test_a_checkout_over_the_limits_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    for i in range(3):
        (repo / f"f{i}.py").write_text("x\n")
    monkeypatch.chdir(repo)
    monkeypatch.setattr(mc, "MAX_COPY_FILES", 2)
    with pytest.raises(CheckError, match="too large"):
        mc.copy_checkout(tmp_path)


# ---- through the host ------------------------------------------------------------------

CALC = src(
    """
    def clamp(value, low, high):
        if value < low:
            return low
        if value > high:
            return high
        return value


    def is_adult(age):
        return age >= 18
    """
)
CALC_TESTS = src(
    """
    import unittest

    from calc import clamp, is_adult


    class ClampTest(unittest.TestCase):
        def test_inside(self):
            self.assertEqual(clamp(5, 0, 10), 5)

        def test_below(self):
            self.assertEqual(clamp(-1, 0, 10), 0)

        def test_above(self):
            self.assertEqual(clamp(11, 0, 10), 10)

        def test_edges(self):
            self.assertEqual(clamp(0, 0, 10), 0)
            self.assertEqual(clamp(10, 0, 10), 10)


    class AdultTest(unittest.TestCase):
        def test_adult(self):
            self.assertTrue(is_adult(30))
    """
)
COMMAND = ["python3", "-m", "unittest", "discover", "-s", "tests"]


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "tests").mkdir(parents=True)
    (r / "calc.py").write_text(CALC)
    (r / "tests" / "test_calc.py").write_text(CALC_TESTS)
    return r


def settings(**extra: object) -> dict[str, Any]:
    return {"targets": ["calc.py"], "test_command": COMMAND, **extra}


def snapshot(root: Path) -> list[tuple[str, bytes]]:
    return sorted(
        (p.relative_to(root).as_posix(), p.read_bytes()) for p in root.rglob("*") if p.is_file()
    )


def mutation(tmp_path: Path, repo: Path, config: dict[str, Any] | None = None) -> ModuleResult:
    return module_of(
        run_key(
            tmp_path,
            repo,
            "quality.mutation_smoke",
            config or settings(),
            context=Context.MANUAL,
        )
    )


@POSIX
@NEEDS_PYTHON3
def test_a_mutant_the_tests_do_not_notice_is_a_finding(tmp_path: Path, repo: Path) -> None:
    result = mutation(tmp_path, repo)
    assert result.status is ModuleStatus.FINDINGS
    survived = [(f.symbol, f.span.line_start, f.message) for f in result.findings if f.span]
    assert survived == [
        ("is_adult", 10, "mutant survived: `18` replaced by `19`; the tests still passed")
    ]
    assert all(f.rule_id == "mutation/survived" and f.path == "calc.py" for f in result.findings)
    assert result.coverage and result.coverage.unit == "mutants"
    assert result.coverage.detail is not None and "killed" in result.coverage.detail
    assert result.coverage.analyzed == 8
    assert result.coverage.detail.startswith("7 of 8 mutants killed (87%)")


@POSIX
@NEEDS_PYTHON3
def test_the_checkout_is_never_modified(tmp_path: Path, repo: Path) -> None:
    before = snapshot(repo)
    mutation(tmp_path, repo)
    assert snapshot(repo) == before
    assert not list(repo.rglob("__pycache__"))


@POSIX
@NEEDS_PYTHON3
def test_a_stronger_test_kills_the_mutant(tmp_path: Path, repo: Path) -> None:
    (repo / "tests" / "test_calc.py").write_text(
        CALC_TESTS
        + "        self.assertFalse(is_adult(17))\n        self.assertTrue(is_adult(18))\n"
    )
    assert mutation(tmp_path, repo).status is ModuleStatus.PASSED


@POSIX
@NEEDS_PYTHON3
def test_a_minimum_score_makes_a_high_severity_finding(tmp_path: Path, repo: Path) -> None:
    result = mutation(tmp_path, repo, settings(min_score_percent=100))
    below = [f for f in result.findings if f.rule_id == "mutation/score-below-minimum"]
    assert len(below) == 1 and below[0].severity.value == "high"
    assert "below the declared 100%" in below[0].message


@POSIX
@NEEDS_PYTHON3
def test_at_most_max_mutants_are_run(tmp_path: Path, repo: Path) -> None:
    result = mutation(tmp_path, repo, settings(max_mutants=3))
    assert result.coverage and result.coverage.analyzed == 3


@POSIX
@NEEDS_PYTHON3
def test_tests_that_fail_before_mutation_make_the_result_incomplete(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "tests" / "test_calc.py").write_text(CALC_TESTS.replace("5)", "6)", 1))
    result = mutation(tmp_path, repo)
    assert result.status is ModuleStatus.INCOMPLETE
    assert result.reason is not None and "exited with 1 on the unmodified code" in result.reason
    assert not result.findings


@POSIX
@NEEDS_PYTHON3
def test_a_mutant_that_hangs_is_killed_by_the_timeout_and_counts_as_caught(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "loop.py").write_text(
        "def count(n):\n    i = 0\n    while i < n:\n        i = i + 1\n    return i\n"
    )
    (repo / "tests" / "test_loop.py").write_text(
        "import unittest\nfrom loop import count\n\n\nclass T(unittest.TestCase):\n"
        "    def test_count(self):\n        self.assertEqual(count(3), 3)\n"
    )
    result = mutation(tmp_path, repo, settings(targets=["loop.py"], mutant_timeout_s=1))
    # `0` -> `1` changes nothing observable (an equivalent mutant); the `+` -> `-` mutant loops
    # forever, was killed by the timeout and so is not among the survivors.
    assert [f.message for f in result.findings] == [
        "mutant survived: `0` replaced by `1`; the tests still passed"
    ]
    assert result.coverage and result.coverage.detail is not None
    assert result.coverage.detail.startswith("4 of 5 mutants killed")


@POSIX
@NEEDS_PYTHON3
def test_the_time_budget_stops_the_run_and_says_what_was_not_reached(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "tests" / "test_slow.py").write_text(
        "import time, unittest\n\n\nclass T(unittest.TestCase):\n"
        "    def test_slow(self):\n        time.sleep(1.2)\n"
    )
    result = mutation(tmp_path, repo, settings(time_budget_s=10, mutant_timeout_s=20))
    assert result.coverage and result.coverage.detail is not None
    assert result.coverage.analyzed < 8
    assert "not run (time budget)" in result.coverage.detail


@POSIX
@NEEDS_PYTHON3
def test_a_baseline_slower_than_the_mutant_timeout_is_incomplete_not_a_mass_kill(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "tests" / "test_slow.py").write_text(
        "import time, unittest\n\n\nclass T(unittest.TestCase):\n"
        "    def test_slow(self):\n        time.sleep(2.5)\n"
    )
    result = mutation(tmp_path, repo, settings(mutant_timeout_s=1))
    assert result.status is ModuleStatus.INCOMPLETE
    assert result.reason is not None and "mutant_timeout_s (1s)" in result.reason
    assert not result.findings


def test_a_selection_cut_short_by_the_budget_is_incomplete_with_results_kept(
    tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [0.0]
    calls: list[float] = []

    def fake_tests(command: list[str], cwd: Path, timeout: float, env: Any = None) -> int | str:
        calls.append(timeout)
        now[0] += 5.0
        return 1 if len(calls) > 1 else 0

    monkeypatch.chdir(repo)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(mc, "clock", lambda: now[0])
    monkeypatch.setattr(mc, "run_tests", fake_tests)
    result = mc.run(settings(time_budget_s=30, mutant_timeout_s=20))
    # baseline 5s, so the mutant timeout is 15s; a mutant starts while elapsed + 15 <= 30
    assert calls[1:] == [15.0, 15.0, 15.0]
    assert result.analyzed == 0, "zero coverage with a reason is what the host reads as incomplete"
    assert result.detail is not None and result.detail.startswith("not fully analysed: ")
    assert "3 of 3 mutants killed (100%)" in result.detail
    assert "5 selected not run (time budget)" in result.detail


def test_output_overflow_is_not_a_caught_mutant(
    tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outcomes = iter([0, mc.OVERFLOW, 1, *[1] * 6])
    monkeypatch.chdir(repo)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(mc, "run_tests", lambda *a, **k: next(outcomes))
    result = mc.run(settings())
    assert result.analyzed == 0
    assert result.detail is not None
    assert "7 of 7 mutants killed (100%)" in result.detail
    assert "1 not judged (the tests wrote more output than allowed)" in result.detail


def test_a_baseline_that_floods_its_output_is_incomplete(
    tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repo)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(mc, "run_tests", lambda *a, **k: mc.OVERFLOW)
    result = mc.run(settings())
    assert result.analyzed == 0 and result.detail is not None
    assert "wrote more output than the check allows" in result.detail


def test_a_timed_out_mutant_is_named_in_the_detail(
    tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outcomes = iter([0] + [mc.TIMEOUT] * 8)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr(mc, "run_tests", lambda *a, **k: next(outcomes))
    result = mc.run(settings())
    assert result.detail is not None
    assert result.detail.startswith("8 of 8 mutants killed (100%), 8 of them by timeout")


@POSIX
def test_a_target_below_a_symbolic_link_is_refused(tmp_path: Path, repo: Path) -> None:
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "calc.py").write_text(CALC)
    (repo / "pkg").symlink_to(outside, target_is_directory=True)
    result = mutation(tmp_path, repo, settings(targets=["pkg/calc.py"]))
    assert result.status is ModuleStatus.ERROR
    assert result.reason is not None and "symbolic link" in result.reason


def test_the_enclosing_name_finds_definitions_inside_blocks() -> None:
    source = src(
        """
        import sys
        if sys.platform == "x":
            def a():
                return 1
        else:
            class B:
                def m(self):
                    return 2
        try:
            def c():
                return 3
        except ImportError:
            pass
        """
    )
    assert mc.enclosing(source, 4) == "a"
    assert mc.enclosing(source, 8) == "B.m"
    assert mc.enclosing(source, 11) == "c"
    assert mc.enclosing(source, 1) == ""


@POSIX
def test_bad_settings_are_errors_not_results(tmp_path: Path, repo: Path) -> None:
    for config, text in (
        ({"test_command": COMMAND}, "targets"),
        ({"targets": ["calc.py"]}, "test_command"),
        (settings(targets=["missing.py"]), "does not exist"),
        (settings(targets=["tests"]), "regular Python file"),
        (settings(test_command=["bash", "-c", "true"]), "cannot start a shell"),
    ):
        result = mutation(tmp_path, repo, config)
        assert result.status is ModuleStatus.ERROR, config
        assert result.reason is not None and text in result.reason


@POSIX
def test_a_target_outside_the_checkout_is_refused(tmp_path: Path, repo: Path) -> None:
    result = mutation(tmp_path, repo, settings(targets=["../outside.py"]))
    assert result.status is ModuleStatus.ERROR
    assert os.path.exists(repo / "calc.py")


@POSIX
def test_the_check_is_not_offered_in_a_local_or_pull_request_run(
    tmp_path: Path, repo: Path
) -> None:
    for context in (Context.LOCAL, Context.PULL_REQUEST):
        record = run_key(tmp_path, repo, "quality.mutation_smoke", settings(), context=context)
        assert module_of(record).status is not ModuleStatus.FINDINGS
        assert not module_of(record).findings
        assert module_of(record).status in (ModuleStatus.SKIPPED, ModuleStatus.NOT_APPLICABLE)


@POSIX
@NEEDS_PYTHON3
def test_the_result_says_when_stopping_detached_processes_is_not_guaranteed(
    tmp_path: Path, repo: Path
) -> None:
    result = mutation(tmp_path, repo)
    detail = (result.coverage.detail if result.coverage else None) or ""
    assert ("best effort on macOS" in detail) is (sys.platform == "darwin")
