"""quality.mutation_smoke: selective mutation testing of chosen modules (plugin protocol 1).

Mutation testing asks whether the tests notice when the code is wrong. The check breaks the
configured Python ``targets`` one small change at a time and runs the configured ``test_command``
against each broken copy. A mutant the tests still pass is a ``survived`` finding: that behaviour
is not pinned down by any test.

This check runs the target's own test command, which every other check in this bundle refuses to
do, so it is bounded and contained:

* It is off by default and offered only in the ``scheduled`` and ``manual`` contexts.
* It never touches the checkout. The sources are copied (regular files only, no links, no VCS or
  dependency directories) into the host's private workspace, which is the only place the
  sandbox lets it write, and the mutant is written there. The network is denied.
* The command is an argument list started without a shell, from a bare program name (a shell
  as the program is refused as a guard against mistakes; the sandbox, not that check, is what
  contains the tests). The tests
  must pass on the unmodified copy first; if not, nothing is learned and the result is
  incomplete. Each mutant run has a timeout (a mutant that hangs is killed, which counts as
  caught), and the whole run has a time budget. A selected mutant that was not run, could not
  be generated or was not judged (the tests flooded their output) makes the result incomplete,
  with the findings and the score so far kept.
* Mutants are chosen deterministically: every site is numbered in source order and the selection
  spreads evenly across them, so a rerun with the same code tests the same mutants.

Operators: comparison swaps (``==`` and ``!=``, ``<`` and ``>=`` and so on), ``and``/``or``,
``+``/``-``, ``True``/``False``, an integer plus one, a removed ``not`` and a returned value
replaced by ``None``. Docstrings, annotations, ``assert`` statements and lines marked
``# pragma: no mutate`` are never mutated. Some surviving mutants change nothing observable
(equivalent mutants), so findings are medium confidence and a score is a signal, not a proof.
"""

from __future__ import annotations

import ast
import os
import shutil
import stat
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import _bundle
from _bundle import CheckError, Result, ToolOverflow, ToolTimeout

MAX_TARGETS = 16
MAX_TARGET_BYTES = 256 * 1024
MAX_COPY_FILES = 20_000
MAX_COPY_BYTES = 256 * 1024 * 1024
SHELLS = frozenset(
    {"sh", "bash", "zsh", "dash", "fish", "csh", "tcsh", "ksh", "cmd", "powershell", "pwsh"}
)
PRAGMA = "pragma: no mutate"

_COMPARE = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Lt: ast.GtE,
    ast.LtE: ast.Gt,
    ast.Gt: ast.LtE,
    ast.GtE: ast.Lt,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
}
_SYMBOL = {
    ast.Eq: "==",
    ast.NotEq: "!=",
    ast.Lt: "<",
    ast.LtE: "<=",
    ast.Gt: ">",
    ast.GtE: ">=",
    ast.Is: "is",
    ast.IsNot: "is not",
    ast.In: "in",
    ast.NotIn: "not in",
    ast.And: "and",
    ast.Or: "or",
    ast.Add: "+",
    ast.Sub: "-",
}


@dataclass(frozen=True)
class Site:
    index: int  # position among this file's sites, in source order
    line: int
    description: str  # "`==` replaced by `!=`"
    operator: str  # stable name used for the finding identity


class Mutator(ast.NodeTransformer):
    """Numbers every mutation site in source order and applies the one it is asked to.

    With ``target`` of ``None`` nothing changes and ``sites`` lists every candidate. Otherwise the
    node at that index is replaced and ``applied`` is set.
    """

    def __init__(self, lines: list[str], target: int | None = None) -> None:
        self.lines = lines
        self.target = target
        self.sites: list[Site] = []
        self.applied = False

    def _site(self, node: ast.AST, operator: str, description: str) -> bool:
        line = getattr(node, "lineno", 0)
        if 1 <= line <= len(self.lines) and PRAGMA in self.lines[line - 1]:
            return False
        index = len(self.sites)
        self.sites.append(Site(index, line, description, operator))
        if self.target == index:
            self.applied = True
            return True
        return False

    # nothing in an assert statement or an annotation is mutated
    def visit_Assert(self, node: ast.Assert) -> ast.AST:
        return node

    def visit_arguments(self, node: ast.arguments) -> ast.AST:
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        node.body = [self.visit(child) for child in node.body]
        return node

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_AnnAssign(self, node: ast.AnnAssign) -> ast.AST:
        if node.value is not None:
            node.value = self.visit(node.value)
        return node

    def visit_Compare(self, node: ast.Compare) -> ast.AST:
        self.generic_visit(node)
        old = type(node.ops[0])
        new = _COMPARE.get(old)
        if new and self._site(
            node, f"compare {_SYMBOL[old]}", f"`{_SYMBOL[old]}` replaced by `{_SYMBOL[new]}`"
        ):
            node.ops[0] = new()
        return node

    def visit_BoolOp(self, node: ast.BoolOp) -> ast.AST:
        self.generic_visit(node)
        old = type(node.op)
        new = ast.Or if old is ast.And else ast.And
        if self._site(
            node, f"boolean {_SYMBOL[old]}", f"`{_SYMBOL[old]}` replaced by `{_SYMBOL[new]}`"
        ):
            node.op = new()
        return node

    def visit_BinOp(self, node: ast.BinOp) -> ast.AST:
        self.generic_visit(node)
        old = type(node.op)
        if old in (ast.Add, ast.Sub):
            new = ast.Sub if old is ast.Add else ast.Add
            if self._site(
                node, f"arithmetic {_SYMBOL[old]}", f"`{_SYMBOL[old]}` replaced by `{_SYMBOL[new]}`"
            ):
                node.op = new()
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, bool):
            flipped = not node.value
            if self._site(
                node, f"constant {node.value}", f"`{node.value}` replaced by `{flipped}`"
            ):
                return ast.copy_location(ast.Constant(flipped), node)
        elif isinstance(node.value, int):
            if self._site(
                node, "integer constant", f"`{node.value}` replaced by `{node.value + 1}`"
            ):
                return ast.copy_location(ast.Constant(node.value + 1), node)
        return node

    def visit_UnaryOp(self, node: ast.UnaryOp) -> ast.AST:
        self.generic_visit(node)
        if isinstance(node.op, ast.Not) and self._site(node, "removed not", "`not` removed"):
            return node.operand
        return node

    def visit_Return(self, node: ast.Return) -> ast.AST:
        if node.value is None or (
            isinstance(node.value, ast.Constant) and node.value.value is None
        ):
            return node
        self.generic_visit(node)
        if self._site(node, "return value", "returned value replaced by `None`"):
            return ast.copy_location(ast.Return(ast.Constant(None)), node)
        return node


def sites_of(source: str) -> list[Site]:
    mutator = Mutator(source.splitlines())
    mutator.visit(ast.parse(source))
    return mutator.sites


def mutate(source: str, index: int) -> str | None:
    """The source with mutation site ``index`` applied, or ``None`` if it cannot be produced."""
    mutator = Mutator(source.splitlines(), index)
    try:
        tree = mutator.visit(ast.parse(source))
        if not mutator.applied:
            return None
        ast.fix_missing_locations(tree)
        text = ast.unparse(tree) + "\n"
        compile(text, "<mutant>", "exec")  # a mutant that does not compile proves nothing
    except (SyntaxError, ValueError, RecursionError):
        return None
    return text


def enclosing(source: str, line: int) -> str:
    """Dotted name of the innermost function or class that contains ``line``.

    Definitions inside ``if``, ``try`` and similar blocks count; the walk is iterative so deeply
    nested source cannot exhaust the stack.
    """
    best: tuple[int, str] = (-1, "")
    stack: list[tuple[ast.AST, str]] = [(ast.parse(source), "")]
    while stack:
        node, prefix = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                name = f"{prefix}{child.name}"
                if (
                    child.lineno <= line <= (child.end_lineno or child.lineno)
                    and child.lineno > best[0]
                ):
                    best = (child.lineno, name)
                stack.append((child, f"{name}."))
            else:
                stack.append((child, prefix))
    return best[1]


def select(per_file: list[tuple[str, list[Site]]], limit: int) -> list[tuple[str, Site]]:
    """At most ``limit`` sites, spread evenly over all of them in a fixed order."""
    every = [(path, site) for path, sites in per_file for site in sites]
    if len(every) <= limit:
        return every
    return [every[(i * len(every)) // limit] for i in range(limit)]


# ---- settings --------------------------------------------------------------------------


def int_option(config: dict[str, Any], name: str, default: int, low: int, high: int) -> int:
    value = config.get(name, default)
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise CheckError(f"setting {name} must be an integer from {low} to {high}")
    return value


def test_command(config: dict[str, Any]) -> list[str]:
    command = _bundle.option_paths(config, "test_command")
    if not command or any(not part or "\x00" in part for part in command):
        raise CheckError("setting test_command must be a program and its arguments")
    program = command[0]
    if "/" in program or "\\" in program:
        raise CheckError("test_command must start with a bare program name found on PATH")
    if program.lower().removesuffix(".exe") in SHELLS:
        raise CheckError("test_command is an argument list and cannot start a shell")
    return command


def target_files(config: dict[str, Any]) -> list[str]:
    targets = [_bundle.safe_relative(p) for p in _bundle.option_paths(config, "targets")]
    if not targets or len(targets) > MAX_TARGETS:
        raise CheckError(f"setting targets must name 1 to {MAX_TARGETS} Python files")
    for rel in targets:
        parts = rel.split("/")
        if any(os.path.islink("/".join(parts[: i + 1])) for i in range(len(parts))):
            raise CheckError(
                f"target path must not contain a symbolic link: {_bundle.clean(rel, 80)}"
            )
        try:
            info = os.lstat(rel)
        except OSError as exc:
            raise CheckError(f"target does not exist: {_bundle.clean(rel, 80)}") from exc
        if not rel.endswith(".py") or not os.path.isfile(rel) or os.path.islink(rel):
            raise CheckError(f"target must be a regular Python file: {_bundle.clean(rel, 80)}")
        if info.st_size > MAX_TARGET_BYTES:
            raise CheckError(f"target is larger than 256 KiB: {_bundle.clean(rel, 80)}")
    return list(dict.fromkeys(targets))


# ---- the private copy ------------------------------------------------------------------


def copy_checkout(dest: Path) -> None:
    """Copy the regular files of the checkout, skipping links and vendored directories."""
    files = size = 0
    for current, dirs, names in os.walk(os.getcwd(), followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _bundle.SKIP_DIRS)
        base = Path(os.path.relpath(current, os.getcwd()))
        for name in sorted(names):
            source = Path(current, name)
            info = source.lstat()
            if not stat.S_ISREG(info.st_mode):
                continue
            files += 1
            size += info.st_size
            if files > MAX_COPY_FILES or size > MAX_COPY_BYTES:
                raise CheckError("the checkout is too large to copy for mutation testing")
            target = dest / base / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)


def workspace() -> str:
    root = os.environ.get("TMPDIR") or os.environ.get("TEMP") or ""
    if not root or not os.path.isdir(root):
        raise CheckError("no private workspace is available for the mutation copy")
    return root


# ---- running ---------------------------------------------------------------------------


clock = time.monotonic


def normalise(source: str) -> str:
    """The source as every mutant is written: parsed and printed back, comments dropped."""
    return ast.unparse(ast.parse(source)) + "\n"


TIMEOUT = "timeout"
OVERFLOW = "overflow"


def run_tests(
    command: list[str], cwd: Path, timeout: float, env: dict[str, str] | None = None
) -> int | str:
    """Exit status of the test command, ``TIMEOUT`` when it ran too long or ``OVERFLOW`` when it
    wrote more output than allowed.

    A hang is a documented way for a mutant to be caught; a flood of output proves nothing about
    the tests, so the two are never confused.
    """
    try:
        done = _bundle.run_tool(command, cwd=str(cwd), timeout=timeout, env=env, contain=True)
    except ToolTimeout:
        return TIMEOUT
    except ToolOverflow:
        return OVERFLOW
    return done.returncode


def run(config: dict[str, Any]) -> Result:
    command = test_command(config)
    targets = target_files(config)
    limit = int_option(config, "max_mutants", 20, 1, 200)
    per_mutant = int_option(config, "mutant_timeout_s", 60, 1, 600)
    budget = int_option(config, "time_budget_s", 900, 10, 3000)
    minimum = int_option(config, "min_score_percent", 0, 0, 100)

    sources: dict[str, str] = {}
    for rel in targets:
        text = _bundle.read_source(rel)
        if text is None:
            raise CheckError(f"target is not readable UTF-8 text: {_bundle.clean(rel, 80)}")
        sources[rel] = text
    try:
        per_file = [(rel, sites_of(sources[rel])) for rel in targets]
    except (SyntaxError, ValueError, RecursionError) as exc:
        raise CheckError(f"a target cannot be parsed: {_bundle.clean(exc, 100)}") from exc
    chosen = select(per_file, limit)
    if not chosen:
        return Result([], 0, "mutants", "the targets contain nothing that can be mutated")

    started = clock()
    findings: list[dict[str, Any]] = []
    killed = survived = timed_out = unbuildable = not_run = flooded = 0
    with tempfile.TemporaryDirectory(dir=workspace(), prefix="mutation-") as tmp:
        copy = Path(tmp) / "work"
        copy.mkdir()
        copy_checkout(copy)
        # Mutants are written back as printed syntax trees, so the baseline is the same
        # reformatted code: a test that reads the source text then fails here, up front, and
        # does not turn every mutant into a false kill.
        for rel in targets:
            if not (copy / rel).is_file():
                raise CheckError(
                    f"target is not part of the copied checkout: {_bundle.clean(rel, 80)}"
                )
            (copy / rel).write_text(normalise(sources[rel]), encoding="utf-8")
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        baseline_started = clock()
        status = run_tests(command, copy, float(min(per_mutant, budget)), env)
        if status != 0:
            reason = {
                TIMEOUT: f"did not finish within mutant_timeout_s ({per_mutant}s)",
                OVERFLOW: "wrote more output than the check allows",
            }.get(str(status), f"exited with {status}")
            return Result(
                [],
                0,
                "mutants",
                f"the test command {reason} on the unmodified code "
                "(re-printed as mutants are); nothing mutated",
            )
        baseline = clock() - baseline_started
        timeout = min(float(per_mutant), max(10.0, 3 * baseline))
        for position, (rel, site) in enumerate(chosen):
            if clock() - started + timeout > budget:
                not_run = len(chosen) - position
                break
            mutant = mutate(sources[rel], site.index)
            if mutant is None:
                unbuildable += 1
                continue
            path = copy / rel
            try:
                path.write_text(mutant, encoding="utf-8")
                outcome = run_tests(command, copy, timeout, env)
            finally:
                path.write_text(normalise(sources[rel]), encoding="utf-8")
            if outcome == 0:
                survived += 1
                symbol = enclosing(sources[rel], site.line)
                findings.append(
                    _bundle.finding(
                        "mutation/survived",
                        "medium",
                        rel,
                        f"mutant survived: {site.description}; the tests still passed",
                        line=site.line,
                        symbol=symbol or None,
                        context=f"{site.operator} in {symbol or 'module'}",
                        guidance="Add a test that fails when this behaviour changes.",
                        confidence="medium",
                    )
                )
            elif outcome == OVERFLOW:
                flooded += 1
            else:
                killed += 1
                timed_out += outcome == TIMEOUT
    tested = killed + survived
    score = (100 * killed) // tested if tested else 0
    detail = f"{killed} of {tested} mutants killed ({score}%)"
    if timed_out:
        detail += f", {timed_out} of them by timeout"
    if note := _bundle.containment_note():
        detail += f"; {note}"
    gaps = []
    if not_run:
        gaps.append(f"{not_run} selected not run (time budget)")
    if flooded:
        gaps.append(f"{flooded} not judged (the tests wrote more output than allowed)")
    if unbuildable:
        gaps.append(f"{unbuildable} could not be generated")
    if minimum and tested and score < minimum:
        findings.append(
            _bundle.finding(
                "mutation/score-below-minimum",
                "high",
                targets[0],
                f"{killed} of {tested} mutants killed ({score}%), below the declared {minimum}%",
                context="mutation score below the declared minimum",
                guidance="Add tests for the surviving mutants.",
            )
        )
    if gaps:
        # Findings and the score so far are kept, but coverage is zero with the reason, which
        # the host reads as incomplete: a partly run selection is never a pass.
        return Result(findings, 0, "mutants", f"not fully analysed: {detail}; " + "; ".join(gaps))
    return Result(findings, tested, "mutants", detail)


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
