"""quality.test_integrity: static signs that tests cannot fail (plugin protocol 1).

Nothing is executed. The check reads test source and reports what it can recognise statically,
with a confidence that says how sure that is: a test with no assertion is a sign, not proof, and
is only ``medium`` confidence, while ``assert True`` or an empty body is certain. A passing
integrity check does not show the tests are good, only that none of these patterns were found.

Python (``test_*.py``, ``*_test.py``, ``conftest.py``), read from the syntax tree:

* ``no-assertions``: a test with no ``assert``, no ``raises``/``warns``/``fail`` block and no call
  to a helper whose name contains ``assert``, ``expect`` or ``verify`` (more through the
  ``assertion_helpers`` setting).
* ``empty-test``: a body that is only ``pass``, ``...`` or a docstring.
* ``always-true-assertion``: ``assert True``, ``assert 1`` or comparing an expression to itself.
* ``swallowed-exception``: a broad ``except`` that does nothing, inside a test.
* ``unconditional-skip`` and ``non-strict-xfail``: tests that never run or can pass while wrong.
* ``all-skipped`` (suite level), ``no-tests-in-file`` and ``test-suppression`` (``collect_ignore``
  in ``conftest.py`` and ``--ignore``/``--deselect`` in the pytest configuration).

JavaScript and TypeScript (``*.test.*``, ``*.spec.*``, ``__tests__``) are read as text: a focused
test (``.only``, which makes the runner skip the rest), ``skipped-test`` and a file whose tests
contain no ``expect``/``assert``. Coverage is the number of tests examined; no tests found is
incomplete, never clean. Coverage trends are judged by ``quality.coverage``, not here.
"""

from __future__ import annotations

import ast
import configparser
import re
import sys
import tomllib
from dataclasses import dataclass, field, replace
from typing import Any

import _bundle
from _bundle import CheckError, Result

SUFFIXES = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
ASSERTION_WORDS = ("assert", "raises", "warns", "fail", "expect", "verify")
_SKIP = {"pytest.mark.skip", "mark.skip", "unittest.skip", "skip"}
_XFAIL = {"pytest.mark.xfail", "mark.xfail"}
_PY_TEST_FILE = re.compile(r"(^|/)(test_[^/]*|[^/]*_test)\.py$")
_JS_TEST_FILE = re.compile(r"(\.(test|spec)\.[cm]?[jt]sx?$)|(^|/)__tests__/")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT = re.compile(r"(?m)(^|[^:'\"`])//[^\n]*")
# A call counts only as a bare name or `it.only`-style member, never as a method of something
# else (`model.fit(...)`, `pattern.test(x)`), and the x/f prefixed names only when the first
# argument is a string or template literal, as a test title is.
_NOT_MEMBER = r"(?<![.\w$])"
_TITLE = r"\s*\(\s*['\"`]"
_JS_TEST = re.compile(
    _NOT_MEMBER
    + r"(?:(?:it|test)(?:\.(?:only|skip|concurrent))?\s*\(|(?:xit|xtest|fit|ftest)"
    + _TITLE
    + ")"
)
_JS_FOCUS = re.compile(
    _NOT_MEMBER + r"(?:(?:it|test|describe)\.only\s*\(|(?:fit|ftest|fdescribe)" + _TITLE + ")"
)
_JS_SKIP = re.compile(
    _NOT_MEMBER + r"(?:(?:it|test|describe)\.skip\s*\(|(?:xit|xtest|xdescribe)" + _TITLE + ")"
)
_JS_ASSERT = re.compile(
    r"\bexpect\s*[(.]|\bassert\b|\.should\b|\bexpectTypeOf\b|\bt\.(?:is|true|false|deepEqual|throws)\b"
)
_IGNORE_OPTIONS = re.compile(r"--(?:ignore|ignore-glob|deselect)\b")


@dataclass
class Tally:
    tests: int = 0
    skipped: int = 0
    findings: list[dict[str, Any]] = field(default_factory=list)
    first_file: str | None = None

    def add(self, rule: str, severity: str, path: str, message: str, **kw: Any) -> None:
        self.findings.append(_bundle.finding(rule, severity, path, message, **kw))


def dotted(node: ast.AST) -> str:
    """``pytest.mark.skip`` for an attribute chain, a call of one, or a bare name."""
    if isinstance(node, ast.Call):
        return dotted(node.func)
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}"
    return node.id if isinstance(node, ast.Name) else ""


def _marks(decorators: list[ast.expr], names: set[str]) -> list[ast.expr]:
    return [d for d in decorators if dotted(d) in names]


def _strict(marker: ast.expr) -> bool:
    if isinstance(marker, ast.Call):
        return any(
            k.arg == "strict" and isinstance(k.value, ast.Constant) and k.value.value is True
            for k in marker.keywords
        )
    return False


def _module_skipped(tree: ast.Module) -> bool:
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "pytestmark" for t in node.targets
        ):
            values = (
                node.value.elts if isinstance(node.value, ast.List | ast.Tuple) else [node.value]
            )
            if any(dotted(v) in _SKIP for v in values):
                return True
    return False


def _only_filler(body: list[ast.stmt]) -> bool:
    return all(
        isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
        for s in body
    )


def _constant_true(test: ast.expr) -> bool:
    if isinstance(test, ast.Constant):
        return bool(test.value)
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Eq | ast.Is)
    ):
        left = test.left
        # Comparing two calls is a determinism test (f(x) == f(x)), not a tautology.
        if any(isinstance(n, ast.Call) for n in ast.walk(left)):
            return False
        return ast.dump(left) == ast.dump(test.comparators[0])
    return False


def _swallows(node: ast.Try) -> bool:
    for handler in node.handlers:
        broad = handler.type is None or dotted(handler.type) in ("Exception", "BaseException")
        if broad and _only_filler(handler.body):
            return True
    return False


def has_assertion(fn: ast.AST, words: tuple[str, ...]) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Assert):
            return True
        if isinstance(node, ast.Call):
            name = dotted(node.func).rsplit(".", 1)[-1].lower()
            if any(word in name for word in words):
                return True
    return False


def python_tests(
    tree: ast.Module,
) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef, bool]]:
    """(name, function, class-level skip) for each test function and test-class method."""
    found: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef, bool]] = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name.startswith(
            "test"
        ):
            found.append((node.name, node, False))
        elif isinstance(node, ast.ClassDef) and (
            node.name.startswith("Test") or any(dotted(b).endswith("TestCase") for b in node.bases)
        ):
            skipped = bool(_marks(node.decorator_list, _SKIP))
            for item in node.body:
                if isinstance(
                    item, ast.FunctionDef | ast.AsyncFunctionDef
                ) and item.name.startswith("test"):
                    found.append((f"{node.name}.{item.name}", item, skipped))
    return found


def analyse_python(path: str, source: str, words: tuple[str, ...], tally: Tally) -> None:
    tree = ast.parse(source, filename=path)
    module_skipped = _module_skipped(tree)
    tests = python_tests(tree)
    if not tests:
        tally.add(
            "test-integrity/no-tests-in-file",
            "low",
            path,
            "the file is named like a test file but defines no tests",
            confidence="medium",
            context="no tests in file",
        )
    for name, fn, class_skipped in tests:
        tally.tests += 1
        tally.first_file = tally.first_file or path
        skip = _marks(fn.decorator_list, _SKIP)
        first = fn.body[0] if fn.body else None
        called_skip = (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Call)
            and dotted(first.value.func) in ("pytest.skip", "self.skipTest")
        )
        if module_skipped or class_skipped or skip or called_skip:
            tally.skipped += 1
            tally.add(
                "test-integrity/unconditional-skip",
                "low",
                path,
                f"{name} is skipped unconditionally and never runs",
                line=fn.lineno,
                symbol=name,
                context=f"unconditional skip of {name}",
            )
            continue
        for marker in _marks(fn.decorator_list, _XFAIL):
            if not _strict(marker):
                tally.add(
                    "test-integrity/non-strict-xfail",
                    "low",
                    path,
                    f"{name} is xfail without strict=True, so it can pass or fail unnoticed",
                    line=fn.lineno,
                    symbol=name,
                    context=f"non-strict xfail of {name}",
                    confidence="medium",
                )
        if _only_filler(fn.body):
            tally.add(
                "test-integrity/empty-test",
                "medium",
                path,
                f"{name} has an empty body and cannot fail",
                line=fn.lineno,
                symbol=name,
                context=f"empty test {name}",
            )
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Assert) and _constant_true(node.test):
                tally.add(
                    "test-integrity/always-true-assertion",
                    "medium",
                    path,
                    f"{name} asserts something that is always true",
                    line=node.lineno,
                    symbol=name,
                    context=f"always true assertion in {name}",
                )
            elif isinstance(node, ast.Try) and _swallows(node):
                tally.add(
                    "test-integrity/swallowed-exception",
                    "medium",
                    path,
                    f"{name} catches every exception and does nothing, so a failure is hidden",
                    line=node.lineno,
                    symbol=name,
                    context=f"swallowed exception in {name}",
                    confidence="medium",
                )
        if not has_assertion(fn, words):
            tally.add(
                "test-integrity/no-assertions",
                "medium",
                path,
                f"{name} has no assertion or assertion helper call that can be recognised",
                line=fn.lineno,
                symbol=name,
                context=f"no assertions in {name}",
                confidence="medium",
                guidance="Assert on a result, or name your assertion helper in assertion_helpers.",
            )


def collection_suppression(path: str, source: str, tally: Tally) -> None:
    """``collect_ignore`` and ``collect_ignore_glob`` in a conftest.py."""
    tree = ast.parse(source, filename=path)
    for node in tree.body:
        targets = (
            node.targets
            if isinstance(node, ast.Assign)
            else [node.target]
            if isinstance(node, ast.AnnAssign)
            else []
        )
        for target in targets:
            if (
                isinstance(target, ast.Name)
                and target.id in ("collect_ignore", "collect_ignore_glob")
                and isinstance(getattr(node, "value", None), ast.List | ast.Tuple)
                and getattr(node.value, "elts", None)
            ):
                tally.add(
                    "test-integrity/test-suppression",
                    "low",
                    path,
                    f"{target.id} keeps tests out of the collected suite",
                    line=node.lineno,
                    context=f"{target.id} in {path}",
                )


def configuration_suppression(tally: Tally) -> list[str]:
    """``--ignore``, ``--ignore-glob`` and ``--deselect`` in the pytest ``addopts``.

    Returns the configuration files that exist but could not be examined (unreadable, over
    1 MiB, not valid text or not valid TOML/INI): one of them might hold the suppression.
    """
    unexamined: list[str] = []
    for name in ("pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml"):
        try:
            with open(name, "rb") as handle:
                data = handle.read(_bundle.MAX_SOURCE_BYTES + 1)
        except FileNotFoundError:
            continue
        except OSError:
            unexamined.append(name)
            continue
        addopts: object = None
        try:
            if len(data) > _bundle.MAX_SOURCE_BYTES:
                raise ValueError("too large")
            if name == "pyproject.toml":
                table = tomllib.loads(data.decode("utf-8")).get("tool", {})
                addopts = table.get("pytest", {}).get("ini_options", {}).get("addopts")
            else:
                parser = configparser.ConfigParser(interpolation=None)
                parser.read_string(data.decode("utf-8"))
                section = "tool:pytest" if name == "setup.cfg" else "pytest"
                addopts = parser.get(section, "addopts", fallback=None)
        except (ValueError, UnicodeDecodeError, configparser.Error):
            unexamined.append(name)
            continue
        text = " ".join(addopts) if isinstance(addopts, list) else str(addopts or "")
        if _IGNORE_OPTIONS.search(text):
            tally.add(
                "test-integrity/test-suppression",
                "low",
                name,
                "the pytest configuration keeps tests out of the run with --ignore or --deselect",
                context=f"addopts in {name}",
            )
    return unexamined


def _blank(match: re.Match[str]) -> str:
    return "\n" * match.group(0).count("\n")


def analyse_javascript(path: str, source: str, tally: Tally) -> None:
    text = _BLOCK_COMMENT.sub(_blank, source)
    text = _LINE_COMMENT.sub(lambda m: m.group(1), text)
    tests = _JS_TEST.findall(text)
    tally.tests += len(tests)
    if tests:
        tally.first_file = tally.first_file or path
    for match in _JS_FOCUS.finditer(text):
        tally.add(
            "test-integrity/focused-test",
            "high",
            path,
            "a focused test (.only) makes the runner skip every other test",
            line=text.count("\n", 0, match.start()) + 1,
            context="focused test",
        )
    for match in _JS_SKIP.finditer(text):
        if "describe" not in match.group(0):
            tally.skipped += 1
        tally.add(
            "test-integrity/skipped-test",
            "low",
            path,
            "a test or suite is skipped and never runs",
            line=text.count("\n", 0, match.start()) + 1,
            context="skipped test",
        )
    if tests and not _JS_ASSERT.search(text):
        tally.add(
            "test-integrity/no-assertions",
            "medium",
            path,
            f"{len(tests)} tests but no expect or assert call that can be recognised",
            context="no assertions in file",
            confidence="medium",
        )


def is_directory(skip: _bundle.Skip) -> bool:
    """A directory that could not be listed may hide test files, so it always counts."""
    return skip.reason.startswith(("directory", "symbolic link to a directory"))


def classify(rel: str) -> str | None:
    """ "python" and "js" test files and "conftest"; anything else is not read."""
    if rel == "conftest.py" or rel.endswith("/conftest.py"):
        return "conftest"
    if rel.endswith(".py"):
        return "python" if _PY_TEST_FILE.search(rel) else None
    return "js" if _JS_TEST_FILE.search(rel) else None


def run(config: dict[str, Any]) -> Result:
    helpers = tuple(h.lower() for h in _bundle.option_paths(config, "assertion_helpers"))
    if any(not h or len(h) > 64 for h in helpers):
        raise CheckError("assertion_helpers must be non-empty names of at most 64 characters")
    walk = _bundle.walk_source(
        SUFFIXES, _bundle.option_paths(config, "paths"), _bundle.option_paths(config, "exclude")
    )
    # A file that is not a test file is never read, so being unable to read it costs nothing.
    walk = replace(
        walk,
        skipped=tuple(s for s in walk.skipped if classify(s.path) is not None or is_directory(s)),
    )
    tally = Tally()
    unparsed: list[str] = []
    files = 0
    for rel in walk.files:
        kind = classify(rel)
        if kind is None:
            continue
        source = _bundle.read_source(rel)
        if source is None:
            unparsed.append(rel)
            continue
        try:
            if kind == "js":
                analyse_javascript(rel, source, tally)
            elif kind == "conftest":
                collection_suppression(rel, source, tally)
            else:
                analyse_python(rel, source, helpers + ASSERTION_WORDS, tally)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            unparsed.append(rel)
            continue
        files += 1
    unparsed.extend(configuration_suppression(tally))
    if tally.tests and tally.skipped == tally.tests:
        tally.add(
            "test-integrity/all-skipped",
            "high",
            tally.first_file or "<suite>",
            f"every discovered test ({tally.tests}) is skipped, so the suite proves nothing",
            context="all discovered tests are skipped",
        )
    if walk.skipped or walk.truncated or unparsed:
        return _bundle.scan_result(tally.findings, walk, files, unparsed)
    if not tally.tests:
        return Result(tally.findings, 0, "tests", "no tests were found in the checkout")
    detail = f"{tally.tests} tests in {files} files examined, {tally.skipped} skipped"
    return Result(tally.findings, tally.tests, "tests", detail)


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
