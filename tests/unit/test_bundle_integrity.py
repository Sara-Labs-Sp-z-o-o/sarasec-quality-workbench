"""Default bundle: the test-integrity check (E-BPR06). Fixtures are synthetic."""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path

import integrity_check as ic
import pytest
from _bundle import CheckError
from bundle_support import module_of, run_key

from sarasec.findings.models import ModuleStatus

POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)

WORDS = ic.ASSERTION_WORDS


def py(source: str, words: tuple[str, ...] = WORDS) -> tuple[ic.Tally, list[tuple[str, str]]]:
    tally = ic.Tally()
    ic.analyse_python("tests/test_x.py", textwrap.dedent(source), words, tally)
    return tally, sorted((f["rule_id"].split("/")[1], f.get("symbol", "")) for f in tally.findings)


def js(source: str) -> tuple[ic.Tally, list[tuple[str, int]]]:
    tally = ic.Tally()
    ic.analyse_javascript("web/a.test.ts", textwrap.dedent(source), tally)
    return tally, sorted(
        (f["rule_id"].split("/")[1], f.get("span", {}).get("line_start", 0)) for f in tally.findings
    )


# ---- Python: what counts as a test and as an assertion ---------------------------------


def test_a_test_with_an_assertion_is_clean() -> None:
    tally, found = py(
        """
        import pytest
        def test_a():
            assert 1 + 1 == 2
        def test_b():
            with pytest.raises(ValueError):
                int("x")
        class TestK:
            def test_c(self):
                self.assertEqual(1, 1)
            def helper(self):
                pass
        def test_d(mock):
            mock.assert_called_once()
        def test_e():
            verify_output("x")
        """
    )
    assert found == [] and tally.tests == 5


def test_a_test_without_any_recognisable_assertion_is_a_medium_confidence_finding() -> None:
    tally, found = py("def test_runs():\n    compute(1)\n")
    assert found == [("no-assertions", "test_runs")]
    assert tally.findings[0]["confidence"] == "medium"


def test_helpers_named_in_settings_count_as_assertions() -> None:
    source = "def test_runs():\n    check_response(1)\n"
    assert py(source)[1] == [("no-assertions", "test_runs")]
    assert py(source, ("check_response", *WORDS))[1] == []


def test_empty_tests_and_always_true_assertions_are_certain() -> None:
    tally, found = py(
        """
        def test_pass():
            pass
        def test_doc():
            '''nothing yet'''
            ...
        def test_true():
            assert True
        def test_one():
            assert 1
        def test_same(x):
            assert x.value == x.value
        def test_real(x):
            assert f(x) == f(x)
            assert f(x).digest == f(x).digest
            assert x
        """
    )
    assert found == [
        ("always-true-assertion", "test_one"),
        ("always-true-assertion", "test_same"),
        ("always-true-assertion", "test_true"),
        ("empty-test", "test_doc"),
        ("empty-test", "test_pass"),
    ]
    assert {f["confidence"] for f in tally.findings} == {"high"}


def test_a_broad_except_that_does_nothing_hides_failures() -> None:
    _, found = py(
        """
        def test_hidden():
            try:
                run()
            except Exception:
                pass
            assert True is not None
        def test_narrow():
            try:
                run()
            except KeyError:
                pass
            assert run()
        def test_handled():
            try:
                run()
            except Exception as exc:
                assert str(exc)
        """
    )
    assert found == [("swallowed-exception", "test_hidden")]


def test_skips_and_xfails() -> None:
    tally, found = py(
        """
        import pytest, unittest
        @pytest.mark.skip(reason="later")
        def test_skipped():
            assert False
        @pytest.mark.skipif(sys.platform == "win32", reason="posix")
        def test_conditional():
            assert True is not None
        @pytest.mark.xfail
        def test_loose():
            assert 0
        @pytest.mark.xfail(strict=True)
        def test_strict():
            assert 0
        def test_inline():
            pytest.skip("no")
            assert 1 is not None
        class TestAll:
            @unittest.skip("x")
            def test_m(self):
                self.assertTrue(1)
        """
    )
    assert found == [
        ("non-strict-xfail", "test_loose"),
        ("unconditional-skip", "TestAll.test_m"),
        ("unconditional-skip", "test_inline"),
        ("unconditional-skip", "test_skipped"),
    ]
    assert (tally.tests, tally.skipped) == (6, 3)


def test_a_module_or_class_level_skip_skips_every_test_in_it() -> None:
    tally, found = py(
        "import pytest\npytestmark = pytest.mark.skip\ndef test_a():\n    assert 1 is 1\n"
    )
    assert found == [("unconditional-skip", "test_a")]
    tally, found = py(
        "import pytest\n@pytest.mark.skip\nclass TestK:\n    def test_a(self):\n        assert 2\n"
    )
    assert found == [("unconditional-skip", "TestK.test_a")] and tally.skipped == 1


def test_a_test_file_without_tests_is_a_low_finding() -> None:
    _, found = py("def helper():\n    return 1\n")
    assert found == [("no-tests-in-file", "")]


def test_collect_ignore_in_a_conftest_is_suppression() -> None:
    tally = ic.Tally()
    ic.collection_suppression("conftest.py", "collect_ignore = ['legacy.py']\n", tally)
    ic.collection_suppression("pkg/conftest.py", "collect_ignore_glob: list = []\n", tally)
    assert [(f["rule_id"], f["path"]) for f in tally.findings] == [
        ("test-integrity/test-suppression", "conftest.py")
    ]


def test_the_identity_of_a_finding_does_not_depend_on_its_line() -> None:
    first = py("def test_a():\n    compute(1)\n")[0].findings[0]
    moved = py("\n\n\ndef test_a():\n    compute(1)\n")[0].findings[0]
    assert first["context"] == moved["context"] and first["span"] != moved["span"]


# ---- JavaScript and TypeScript ---------------------------------------------------------


def test_focused_and_skipped_javascript_tests() -> None:
    tally, found = js(
        """
        describe('x', () => {
          it('a', () => { expect(1).toBe(1); });
          it.only('b', () => { expect(2).toBe(2); });
          xit('c', () => { expect(3).toBe(3); });
          describe.skip('d', () => { it('e', () => { expect(4).toBe(4); }); });
        });
        """
    )
    assert found == [("focused-test", 4), ("skipped-test", 5), ("skipped-test", 6)]
    assert (tally.tests, tally.skipped) == (4, 1)


def test_javascript_tests_without_any_assertion_are_flagged_once_per_file() -> None:
    _, found = js("test('a', () => { run(); });\ntest('b', () => { run(); });\n")
    assert found == [("no-assertions", 0)]
    assert js("test('a', () => { assert.equal(1, 1); });\n")[1] == []


def test_methods_named_like_test_helpers_are_not_tests() -> None:
    tally, found = js(
        """
        const history = await model.fit(xs, ys);
        const ok = /a/.test(name);
        function fit(x) { return x; }
        fit(1);
        it('real', () => { expect(history).toBeTruthy(); });
        fit('focused', () => { expect(1).toBe(1); });
        """
    )
    assert tally.tests == 2
    assert found == [("focused-test", 7)]


def test_commented_out_javascript_tests_do_not_count() -> None:
    tally, found = js("// it.only('a', () => {});\n/* test('b', () => {}); */\n")
    assert found == [] and tally.tests == 0


# ---- through the host ------------------------------------------------------------------


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    files = {
        "src/app.py": "def f():\n    return 1\n",
        "tests/test_app.py": "from src.app import f\n\ndef test_f():\n    assert f() == 1\n\n"
        "def test_weak():\n    f()\n",
        "tests/conftest.py": "collect_ignore = ['legacy']\n",
        "web/a.test.ts": "it.only('x', () => { expect(1).toBe(1); });\n",
    }
    for name, text in files.items():
        path = r / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return r


@POSIX
def test_findings_and_tests_examined_as_coverage(tmp_path: Path, repo: Path) -> None:
    result = module_of(run_key(tmp_path, repo, "quality.test_integrity"))
    assert result.status is ModuleStatus.FINDINGS
    assert sorted((f.rule_id.split("/")[1], f.path) for f in result.findings) == [
        ("focused-test", "web/a.test.ts"),
        ("no-assertions", "tests/test_app.py"),
        ("test-suppression", "tests/conftest.py"),
    ]
    assert result.coverage and (result.coverage.analyzed, result.coverage.unit) == (3, "tests")


@POSIX
def test_a_suite_where_everything_is_skipped_is_a_high_severity_finding(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "tests" / "test_app.py").write_text(
        "import pytest\npytestmark = pytest.mark.skip\ndef test_a():\n    assert 1 is 1\n"
    )
    (repo / "web" / "a.test.ts").unlink()
    result = module_of(run_key(tmp_path, repo, "quality.test_integrity"))
    high = [f for f in result.findings if f.severity.value == "high"]
    assert [f.rule_id for f in high] == ["test-integrity/all-skipped"]


@POSIX
def test_pytest_options_that_deselect_tests_are_suppression(tmp_path: Path, repo: Path) -> None:
    (repo / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\naddopts = "-q --deselect tests/test_app.py::test_f"\n'
    )
    result = module_of(run_key(tmp_path, repo, "quality.test_integrity", {"exclude": ["web"]}))
    assert ("test-integrity/test-suppression", "pyproject.toml") in [
        (f.rule_id, f.path) for f in result.findings
    ]


@POSIX
def test_no_tests_at_all_is_incomplete_not_clean(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    (empty / "src").mkdir(parents=True)
    (empty / "src" / "a.py").write_text("x = 1\n")
    result = module_of(run_key(tmp_path, empty, "quality.test_integrity"))
    assert result.status is ModuleStatus.INCOMPLETE
    assert result.reason is not None and "no tests were found" in result.reason


@POSIX
def test_a_test_file_that_cannot_be_parsed_makes_the_result_incomplete(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "tests" / "test_bad.py").write_text("def test_x(:\n")
    result = module_of(run_key(tmp_path, repo, "quality.test_integrity"))
    assert result.status is ModuleStatus.INCOMPLETE
    assert result.reason is not None and "tests/test_bad.py" in result.reason
    assert result.findings


@POSIX
def test_a_source_file_that_is_too_large_to_read_does_not_matter(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "src" / "huge.py").write_bytes(b"#" * (2 * 1024 * 1024))
    result = module_of(run_key(tmp_path, repo, "quality.test_integrity"))
    assert result.status is ModuleStatus.FINDINGS


@POSIX
def test_assertion_helper_setting_removes_the_finding_and_is_validated(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "tests" / "test_app.py").write_text("def test_weak():\n    check_ok()\n")
    clean = module_of(
        run_key(
            tmp_path,
            repo,
            "quality.test_integrity",
            {"assertion_helpers": ["check_ok"], "exclude": ["web", "tests/conftest.py"]},
        )
    )
    assert clean.status is ModuleStatus.PASSED
    with pytest.raises(CheckError):
        from _bundle import option_paths

        option_paths({"assertion_helpers": "check_ok"}, "assertion_helpers")


@POSIX
def test_a_test_file_with_a_very_long_path_that_cannot_be_read_still_counts(
    tmp_path: Path, repo: Path
) -> None:
    deep = repo / "tests"
    for i in range(5):
        deep = deep / ("d" * 30 + str(i))
    deep.mkdir(parents=True)
    (deep / "test_big.py").write_bytes(b"#" * (2 * 1024 * 1024))
    result = module_of(run_key(tmp_path, repo, "quality.test_integrity"))
    assert result.status is ModuleStatus.INCOMPLETE
    assert result.reason is not None and "larger than 1 MiB" in result.reason


@POSIX
def test_a_symlinked_directory_may_hide_tests_so_the_result_is_incomplete(
    tmp_path: Path, repo: Path
) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "test_x.py").write_text("def test_x():\n    pass\n")
    (repo / "linked").symlink_to(elsewhere, target_is_directory=True)
    result = module_of(run_key(tmp_path, repo, "quality.test_integrity"))
    assert result.status is ModuleStatus.INCOMPLETE
    assert result.reason is not None and "linked: symbolic link to a directory" in result.reason
    excluded = module_of(run_key(tmp_path, repo, "quality.test_integrity", {"exclude": ["linked"]}))
    assert excluded.status is ModuleStatus.FINDINGS


@POSIX
def test_a_pytest_configuration_that_cannot_be_read_makes_the_result_incomplete(
    tmp_path: Path, repo: Path
) -> None:
    (repo / "pyproject.toml").write_text("[tool.pytest.ini_options\naddopts = '--ignore=x'\n")
    result = module_of(run_key(tmp_path, repo, "quality.test_integrity"))
    assert result.status is ModuleStatus.INCOMPLETE
    assert result.reason is not None and "pyproject.toml: could not be parsed" in result.reason
    (repo / "pyproject.toml").write_text("[project]\nname = 'x'\n")
    assert module_of(run_key(tmp_path, repo, "quality.test_integrity")).status is not (
        ModuleStatus.INCOMPLETE
    )
