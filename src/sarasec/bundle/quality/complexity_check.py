"""quality.complexity: per-function maintainability limits for Python (plugin protocol 1).

Three measures are taken from the syntax tree of every Python file, with no code executed:

* cyclomatic complexity: 1 plus one for each branch (``if``, conditional expression, loop,
  ``except`` clause, ``match`` case, boolean operand beyond the first, comprehension loop and
  condition). A nested function or class is measured on its own and not added to its parent.
* function length: lines from the ``def`` (or first decorator) to the last line.
* nesting depth: the deepest chain of ``if``, loops, ``try``, ``with`` and ``match`` blocks.

Each limit is a per-target setting. A function over a limit is one finding whose identity is the
function and the measure, not the value, so the baseline recognises it when it changes. Severity
rises with the overshoot (over the limit: low, twice: medium, three times: high), so a function
that gets markedly worse is a regression against the baseline and a slightly worse one is not.
"""

from __future__ import annotations

import ast
import sys
from collections.abc import Iterator
from typing import Any

import _bundle
from _bundle import CheckError, Result

DEFAULTS = {"max_cyclomatic": 10, "max_function_lines": 80, "max_nesting": 4}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = (*_FUNCTIONS, ast.ClassDef, ast.Lambda)
_BLOCKS = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.With,
    ast.AsyncWith,
    ast.Match,
)
_TRY_STAR = getattr(ast, "TryStar", None)


def severity(value: int, limit: int) -> str:
    if value >= 3 * limit:
        return "high"
    return "medium" if value >= 2 * limit else "low"


def _decisions(node: ast.AST) -> int:
    if isinstance(node, ast.If | ast.IfExp | ast.For | ast.AsyncFor | ast.While):
        return 1
    if isinstance(node, ast.ExceptHandler):
        return 1
    if isinstance(node, ast.BoolOp):
        return len(node.values) - 1
    if isinstance(node, ast.comprehension):
        return 1 + len(node.ifs)
    if isinstance(node, ast.match_case):
        return 1
    return 0


def measure(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[int, int, int]:
    """(cyclomatic complexity, line count, nesting depth) of one function."""
    complexity, deepest = 1, 0
    stack: list[tuple[ast.AST, int]] = [(child, 0) for child in ast.iter_child_nodes(fn)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, _SCOPES):
            continue  # measured on its own
        complexity += _decisions(node)
        block = isinstance(node, _BLOCKS) or (_TRY_STAR is not None and isinstance(node, _TRY_STAR))
        inner = depth + 1 if block else depth
        deepest = max(deepest, inner)
        # `elif` is an `if` inside the parent's `else` in the tree, but it is not nested: an
        # if/elif chain stays at one level. A real `else:` containing an `if` is indented deeper.
        chained = (
            node.orelse[0]
            if isinstance(node, ast.If)
            and len(node.orelse) == 1
            and isinstance(node.orelse[0], ast.If)
            and node.orelse[0].col_offset == node.col_offset
            else None
        )
        stack.extend(
            (child, depth if child is chained else inner) for child in ast.iter_child_nodes(node)
        )
    first = min([fn.lineno, *(d.lineno for d in fn.decorator_list)])
    return complexity, (fn.end_lineno or fn.lineno) - first + 1, deepest


def functions(tree: ast.AST) -> Iterator[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """Every function and method with its dotted name, in source order."""
    stack: list[tuple[ast.AST, str]] = [(tree, "")]
    out: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    while stack:
        node, prefix = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, _FUNCTIONS):
                name = f"{prefix}{child.name}"
                out.append((name, child))
                stack.append((child, f"{name}.<locals>."))
            elif isinstance(child, ast.ClassDef):
                stack.append((child, f"{prefix}{child.name}."))
            else:
                stack.append((child, prefix))
    yield from sorted(out, key=lambda item: item[1].lineno)


def int_option(config: dict[str, Any], name: str) -> int:
    value = config.get(name, DEFAULTS[name])
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise CheckError(f"setting {name} must be a positive integer")
    return value


def analyse(path: str, source: str, limits: dict[str, int]) -> list[dict[str, Any]]:
    tree = ast.parse(source, filename=path)
    out: list[dict[str, Any]] = []
    for name, fn in functions(tree):
        complexity, lines, depth = measure(fn)
        end = fn.end_lineno
        for rule, value, key, text in (
            ("complexity/cyclomatic", complexity, "max_cyclomatic", "cyclomatic complexity"),
            ("complexity/function-length", lines, "max_function_lines", "length in lines"),
            ("complexity/nesting", depth, "max_nesting", "nesting depth"),
        ):
            limit = limits[key]
            if value <= limit:
                continue
            out.append(
                _bundle.finding(
                    rule,
                    severity(value, limit),
                    path,
                    f"{name}: {text} {value} exceeds the limit of {limit}",
                    line=fn.lineno,
                    end_line=end,
                    symbol=name,
                    context=f"{text} of {name}",
                    guidance="Split the function or extract the branches into named helpers.",
                )
            )
    return out


def run(config: dict[str, Any]) -> Result:
    limits = {key: int_option(config, key) for key in DEFAULTS}
    walk = _bundle.walk_source(
        (".py",),
        _bundle.option_paths(config, "paths"),
        _bundle.option_paths(config, "exclude"),
    )
    findings: list[dict[str, Any]] = []
    unparsed: list[str] = []
    analysed = 0
    for rel in walk.files:
        source = _bundle.read_source(rel)
        if source is None:
            unparsed.append(rel)
            continue
        try:
            findings.extend(analyse(rel, source, limits))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            unparsed.append(rel)
            continue
        analysed += 1
    if not walk.files:
        return Result([], 0, "files", "no Python files found to measure")
    detail = (
        f"{analysed} files measured; limits cyclomatic {limits['max_cyclomatic']}, "
        f"lines {limits['max_function_lines']}, nesting {limits['max_nesting']}"
    )
    return _bundle.scan_result(findings, walk, analysed, unparsed, detail=detail)


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
