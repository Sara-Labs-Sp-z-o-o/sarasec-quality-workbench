"""quality.architecture: declared module boundaries over the import graph (plugin protocol 1).

SaraSec invents no architectural rules. The target declares them in the check's settings and the
check verifies them against the imports it finds:

* ``forbidden``: ``"A -> B"`` entries. No file matching glob ``A`` may import a file matching ``B``.
* ``layers``: globs ordered from the outermost layer to the innermost. A file may import its own
  layer and the layers listed after it, never one listed before it (no upward dependency).
* ``forbid_cycles``: report import cycles between files.

With none of the three set there is nothing to verify, so the result is incomplete rather than
clean.

The graph is built from syntax, never by running code. Python files are parsed; only imports that
run when the module is loaded count, so imports inside functions and under ``if TYPE_CHECKING:``
are ignored. JavaScript and TypeScript files contribute their relative imports (``./`` and
``../``, with extension and ``index`` resolution, ``import type`` ignored). ``import()`` and
``require()`` of a literal relative path count like any import, wherever they appear; package
names and configured path aliases are not resolved. An import that does not resolve to a file in the
checkout is external and is never reported.
"""

from __future__ import annotations

import ast
import posixpath
import re
import sys
from typing import Any

import _bundle
from _bundle import CheckError, Result

PY = (".py",)
JS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_JS_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".d.ts")
_ALIAS = {".js": (".ts", ".tsx"), ".jsx": (".tsx",), ".mjs": (".mts",), ".cjs": (".cts",)}
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT = re.compile(r"(?m)(^|[^:'\"`])//[^\n]*")
_TYPE_ONLY = re.compile(
    r"\b(?:import|export)\s+type\s+(?:\{[^}]*\}|\*(?:\s+as\s+\w+)?|\w+(?:\s*,\s*\{[^}]*\})?)"
    r"\s*from\s*['\"][^'\"\n]+['\"]"
)
_JS_IMPORT = re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)(['"])([^'"\n]+)\1""")
Edge = tuple[str, int]  # (imported file, line of the import)


# ---- settings --------------------------------------------------------------------------


def pattern_match(pattern: str, path: str) -> bool:
    """A glob, a file or a directory (with or without a trailing slash) over repository paths."""
    return _bundle.selected(path, (pattern,))


def parse_forbidden(entries: list[str]) -> list[tuple[str, str]]:
    rules: list[tuple[str, str]] = []
    for entry in entries:
        left, arrow, right = entry.partition("->")
        left, right = left.strip(), right.strip()
        if not arrow or not left or not right or "->" in right:
            raise CheckError(f"forbidden rule must be 'from-glob -> to-glob': {entry[:80]!r}")
        rules.append((left, right))
    return rules


# ---- imports ---------------------------------------------------------------------------


def _is_type_checking(test: ast.expr) -> bool:
    name = test.attr if isinstance(test, ast.Attribute) else getattr(test, "id", None)
    return name == "TYPE_CHECKING"


def module_imports(tree: ast.Module) -> list[tuple[int, int, str | None, list[str]]]:
    """(line, relative level, module, imported names) for each import run at load time."""
    found: list[tuple[int, int, str | None, list[str]]] = []
    stack: list[ast.stmt] = list(reversed(tree.body))
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Import):
            found.extend((node.lineno, 0, alias.name, []) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.append((node.lineno, node.level, node.module, [a.name for a in node.names]))
        elif isinstance(node, ast.If):
            if not _is_type_checking(node.test):
                stack.extend(reversed(node.body))
            stack.extend(reversed(node.orelse))
        elif isinstance(node, ast.Try | ast.With | ast.For | ast.While | ast.AsyncWith):
            for block in ("body", "handlers", "orelse", "finalbody"):
                children = getattr(node, block, [])
                for child in reversed(children):
                    stack.extend(
                        reversed(child.body) if isinstance(child, ast.ExceptHandler) else [child]
                    )
    return found


def _python_target(path: str, files: frozenset[str]) -> str | None:
    candidates = [f"{path}.py", f"{path}/__init__.py"] if path else ["__init__.py"]
    return next((c for c in candidates if c in files), None)


def resolve_python(
    importer: str,
    level: int,
    module: str | None,
    names: list[str],
    roots: list[str],
    files: frozenset[str],
) -> list[str]:
    """Repository files an import statement refers to; external imports resolve to nothing.

    ``import a.b.c`` is the module a/b/c, or failing that the longest package prefix.
    ``from a.b import c`` is the submodule a/b/c if there is one, otherwise the module a/b.
    """
    parts = module.split(".") if module else []
    if level:
        base = posixpath.dirname(importer)
        for _ in range(level - 1):
            base = posixpath.dirname(base)
        bases = [base]
    else:
        bases = roots

    def find(sequence: list[str]) -> str | None:
        tail = "/".join(sequence)
        for base_dir in bases:
            path = posixpath.join(base_dir, tail) if base_dir and tail else tail or base_dir
            hit = _python_target(path, files)
            if hit:
                return hit
        return None

    found: list[str] = []
    for name in names or [None]:
        if name is None:
            options = [parts[:end] for end in range(len(parts), 0, -1)]
        elif name == "*":
            options = [parts]
        else:
            options = [[*parts, name], parts]
        for option in options:
            hit = find(option)
            if hit:
                found.append(hit)
                break
    return found


def python_edges(path: str, source: str, roots: list[str], files: frozenset[str]) -> dict[str, int]:
    tree = ast.parse(source, filename=path)
    edges: dict[str, int] = {}
    for line, level, module, names in module_imports(tree):
        for target in resolve_python(path, level, module, names, roots, files):
            if target != path:
                edges.setdefault(target, line)
    return edges


def _blank(match: re.Match[str]) -> str:
    return "\n" * match.group(0).count("\n")


def js_specifiers(source: str) -> list[tuple[int, str]]:
    """(line, relative specifier) for each value import; comments and type-only imports ignored."""
    text = _BLOCK_COMMENT.sub(_blank, source)
    text = _LINE_COMMENT.sub(lambda m: m.group(1), text)
    text = _TYPE_ONLY.sub(_blank, text)
    out: list[tuple[int, str]] = []
    for match in _JS_IMPORT.finditer(text):
        spec = match.group(2)
        if spec.startswith(("./", "../")) or spec in (".", ".."):
            out.append((text.count("\n", 0, match.start()) + 1, spec))
    return out


def resolve_js(importer: str, spec: str, files: frozenset[str]) -> str | None:
    base = posixpath.normpath(posixpath.join(posixpath.dirname(importer), spec))
    if base.startswith("../") or base == "..":
        return None  # leaves the repository
    stem, ext = posixpath.splitext(base)
    candidates = [base]
    candidates += [stem + alias for alias in _ALIAS.get(ext, ())]
    candidates += [base + e for e in _JS_EXT]
    candidates += [f"{base}/index{e}" for e in _JS_EXT]
    return next((c for c in candidates if c in files), None)


def js_edges(path: str, source: str, files: frozenset[str]) -> dict[str, int]:
    edges: dict[str, int] = {}
    for line, spec in js_specifiers(source):
        target = resolve_js(path, spec, files)
        if target and target != path:
            edges.setdefault(target, line)
    return edges


# ---- rules -----------------------------------------------------------------------------


def cycles(graph: dict[str, dict[str, int]]) -> list[list[str]]:
    """Strongly connected components with more than one file, each sorted (Tarjan, iterative)."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    order: list[str] = []
    found: list[list[str]] = []
    for root in sorted(graph):
        if root in index:
            continue
        work: list[tuple[str, list[str]]] = [(root, sorted(graph.get(root, {})))]
        index[root] = low[root] = len(index)
        order.append(root)
        on_stack.add(root)
        while work:
            node, pending = work[-1]
            if pending:
                nxt = pending.pop(0)
                if nxt not in graph:
                    continue
                if nxt not in index:
                    index[nxt] = low[nxt] = len(index)
                    order.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, sorted(graph.get(nxt, {}))))
                elif nxt in on_stack:
                    low[node] = min(low[node], index[nxt])
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                members = []
                while True:
                    member = order.pop()
                    on_stack.discard(member)
                    members.append(member)
                    if member == node:
                        break
                if len(members) > 1:
                    found.append(sorted(members))
    return sorted(found)


def verify(
    graph: dict[str, dict[str, int]],
    forbidden: list[tuple[str, str]],
    layers: list[str],
    forbid_cycles: bool,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def layer_of(path: str) -> int | None:
        return next((i for i, p in enumerate(layers) if pattern_match(p, path)), None)

    for src in sorted(graph):
        for dst, line in sorted(graph[src].items()):
            for left, right in forbidden:
                if pattern_match(left, src) and pattern_match(right, dst):
                    findings.append(
                        _bundle.finding(
                            "architecture/forbidden-import",
                            "high",
                            src,
                            f"imports {dst}, which the rule {left} -> {right} forbids",
                            line=line,
                            context=f"{src} imports {dst} (forbidden)",
                            guidance="Depend on an abstraction in an allowed module instead.",
                        )
                    )
            here, there = layer_of(src), layer_of(dst)
            if here is not None and there is not None and there < here:
                findings.append(
                    _bundle.finding(
                        "architecture/layer-violation",
                        "high",
                        src,
                        f"imports {dst} from a higher layer ({layers[there]}); "
                        f"{layers[here]} may only depend on layers listed after it",
                        line=line,
                        context=f"{src} imports {dst} (upward)",
                        guidance="Invert the dependency or move the shared code to a lower layer.",
                    )
                )
    if forbid_cycles:
        for members in cycles(graph):
            first = members[0]
            inside = [d for d in sorted(graph[first]) if d in members]
            shown = " -> ".join([*members[:5], "..."] if len(members) > 5 else members)
            findings.append(
                _bundle.finding(
                    "architecture/import-cycle",
                    "medium",
                    first,
                    f"{len(members)} files import each other in a cycle: {shown}",
                    line=graph[first][inside[0]] if inside else None,
                    context=f"import cycle containing {first}",
                    guidance="Break the cycle: move shared code out or invert one import.",
                )
            )
    return findings


# ---- the check -------------------------------------------------------------------------


def bool_option(config: dict[str, Any], name: str) -> bool:
    value = config.get(name, False)
    if not isinstance(value, bool):
        raise CheckError(f"setting {name} must be true or false")
    return value


def run(config: dict[str, Any]) -> Result:
    forbidden = parse_forbidden(_bundle.option_paths(config, "forbidden"))
    layers = _bundle.option_paths(config, "layers")
    forbid_cycles = bool_option(config, "forbid_cycles")
    if not forbidden and not layers and not forbid_cycles:
        return Result(
            [],
            0,
            "files",
            "no architecture rules declared (settings forbidden, layers or forbid_cycles)",
        )
    extra = [_bundle.safe_relative(p) for p in _bundle.option_paths(config, "source_roots")]
    roots = list(dict.fromkeys(["", "src", *extra]))
    include = _bundle.option_paths(config, "paths")
    exclude = _bundle.option_paths(config, "exclude")
    suffixes = (*PY, *JS)
    # Imports resolve against every file in the checkout, so an import into a file outside
    # `paths` or inside `exclude` is still seen. Only the importing side is limited by them.
    everything = _bundle.walk_source(suffixes)
    walk = _bundle.walk_source(suffixes, include, exclude) if include or exclude else everything
    files = frozenset(everything.files) | {s.path for s in everything.skipped}
    graph: dict[str, dict[str, int]] = {}
    unparsed: list[str] = []
    for rel in walk.files:
        source = _bundle.read_source(rel)
        if source is None:
            unparsed.append(rel)
            continue
        if rel.endswith(PY):
            try:
                graph[rel] = python_edges(rel, source, roots, files)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                unparsed.append(rel)
        else:
            graph[rel] = js_edges(rel, source, files)
    if not walk.files:
        return Result([], 0, "files", "no Python or TypeScript/JavaScript files found")
    edges = sum(len(v) for v in graph.values())
    detail = f"{len(graph)} files, {edges} internal imports"
    unmatched = [
        pattern
        for pattern in [*(side for rule in forbidden for side in rule), *layers]
        if not any(pattern_match(pattern, f) for f in everything.files)
    ]
    if unmatched:
        shown = ", ".join(dict.fromkeys(_bundle.clean(p, 60) for p in unmatched))
        detail += f"; matches no file: {shown}"
    return _bundle.scan_result(
        verify(graph, forbidden, layers, forbid_cycles), walk, len(graph), unparsed, detail=detail
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
