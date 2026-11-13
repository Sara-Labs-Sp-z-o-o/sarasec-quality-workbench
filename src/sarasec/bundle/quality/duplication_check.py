"""quality.duplication: conservative duplicate-block detection (plugin protocol 1).

The check compares source text, not meaning, and is deliberately strict about what counts:

* Lines are compared after collapsing whitespace. Blank lines, comments, import lines and lines
  with no letters or digits (closing braces) are not part of a block, so license headers, import
  lists and brace boilerplate never match.
* A block is a run of at least ``min_lines`` such lines that is identical in two places. Names
  are not normalised, so renamed copies are not found; this keeps false positives low.
* Generated files (a marker such as ``@generated`` or ``DO NOT EDIT`` in the first lines) and the
  ``exclude`` globs are left out, and the number left out is reported.

A finding is made at every location of a block, so it is visible from either copy, and its
identity is the file and the first lines of the block. Growing a duplicate raises its severity
(a block of three times the minimum or more is medium) but does not make it a new finding.
Tests are not excluded by default; a target that does not want them compared excludes them.
"""

from __future__ import annotations

import hashlib
import re
import sys
from collections import defaultdict
from itertools import combinations
from typing import Any

import _bundle
from _bundle import CheckError, Result

SUFFIXES = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
MAX_LINES = 400_000
MAX_ALL_PAIRS = 6
_NO_WORDS = re.compile(r"^[\W_]*$")
_COMMENT = ("#", "//", "/*", "*/", "* ")
_IMPORT = re.compile(r"^(import\b|from\s+\S+\s+import\b|export\s+\*|\}?\s*from\s+['\"])")
_GENERATED = re.compile(r"@generated|do not edit|code generated|auto-?generated", re.IGNORECASE)
Location = tuple[int, int]  # (file index, index of the first significant line)


_PY_LIST_OPEN = re.compile(r"^(?:from\s+\S+\s+)?import\b[^#]*\(\s*(?:#.*)?$")
_JS_LIST_OPEN = re.compile(r"^(?:import|export)\b[^;(]*\{\s*(?://.*)?$")
_LIST_CLOSE = re.compile(r"\)|\}\s*(?:from\b|;|$)")


def significant(source: str) -> list[tuple[int, str]]:
    """(line number, normalised text) of every line that can be part of a duplicate block.

    A multi-line import list (``from a import (`` ... ``)``, ``import {`` ... ``} from``) is
    skipped as a whole, so an identical list of names is no more a duplicate than one import.
    """
    lines: list[tuple[int, str]] = []
    inside_list = False
    for number, raw in enumerate(source.splitlines(), 1):
        text = " ".join(raw.split())
        if inside_list:
            inside_list = not _LIST_CLOSE.search(text)
            continue
        if not text or text.startswith(_COMMENT) or _NO_WORDS.match(text) or _IMPORT.match(text):
            if _PY_LIST_OPEN.match(text) or _JS_LIST_OPEN.match(text):
                inside_list = True
            continue
        if _PY_LIST_OPEN.match(text) or _JS_LIST_OPEN.match(text):
            inside_list = True
            continue
        lines.append((number, text))
    return lines


def is_generated(source: str) -> bool:
    return bool(_GENERATED.search("\n".join(source.splitlines()[:5])))


def _digest(texts: list[str]) -> bytes:
    return hashlib.blake2b("\n".join(texts).encode("utf-8"), digest_size=8).digest()


def int_option(config: dict[str, object], name: str, default: int, low: int, high: int) -> int:
    value = config.get(name, default)
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise CheckError(f"setting {name} must be an integer from {low} to {high}")
    return value


def blocks(
    files: list[list[tuple[int, str]]], width: int
) -> dict[tuple[int, int, int], list[Location]]:
    """Maximal identical runs: {(file, first line index, length): [other locations]}."""
    index: dict[bytes, list[Location]] = defaultdict(list)
    for fi, lines in enumerate(files):
        texts = [t for _, t in lines]
        for i in range(len(texts) - width + 1):
            index[_digest(texts[i : i + width])].append((fi, i))

    diagonals: dict[tuple[int, int, int], list[int]] = defaultdict(list)
    for places in index.values():
        if len(places) < 2:
            continue
        # Every pair for a handful of copies; a common block is chained so the work stays linear.
        pairs = (
            list(combinations(places, 2))
            if len(places) <= MAX_ALL_PAIRS
            else list(zip(places, places[1:], strict=False))
        )
        for a, b in pairs:
            if _same(files, a, b, width):
                diagonals[(a[0], b[0], b[1] - a[1])].append(a[1])

    found: dict[tuple[int, int, int], list[Location]] = defaultdict(list)
    for (fa, fb, delta), starts in diagonals.items():
        starts.sort()
        run_start = previous = starts[0]
        for start in [*starts[1:], None]:
            if start is not None and start == previous + 1:
                previous = start
                continue
            length = previous - run_start + width
            if fa != fb or delta >= length:  # a block cannot overlap its own copy
                found[(fa, run_start, length)].append((fb, run_start + delta))
                found[(fb, run_start + delta, length)].append((fa, run_start))
            if start is not None:
                run_start = previous = start
    return found


def _same(files: list[list[tuple[int, str]]], a: Location, b: Location, width: int) -> bool:
    left = [t for _, t in files[a[0]][a[1] : a[1] + width]]
    right = [t for _, t in files[b[0]][b[1] : b[1] + width]]
    return left == right  # a hash match is only a candidate


def drop_contained(found: dict[tuple[int, int, int], list[Location]]) -> list[tuple[int, int, int]]:
    """Keep the longest block where one lies inside another in the same file.

    A shorter block is kept all the same when it has a partner file that the longer one lacks,
    since dropping it would hide that copy.
    """
    kept: list[tuple[int, int, int]] = []
    for key in sorted(found, key=lambda k: (k[0], -k[2], k[1])):
        fi, start, length = key
        partners = {pf for pf, _ in found[key]}
        covering = [
            k for k in kept if k[0] == fi and k[1] <= start and start + length <= k[1] + k[2]
        ]
        known = {pf for k in covering for pf, _ in found[k]}
        if not covering or not partners <= known:
            kept.append(key)
    return sorted(kept)


def run(config: dict[str, Any]) -> Result:
    width = int_option(config, "min_lines", 12, 3, 200)
    walk = _bundle.walk_source(
        SUFFIXES, _bundle.option_paths(config, "paths"), _bundle.option_paths(config, "exclude")
    )
    names: list[str] = []
    files: list[list[tuple[int, str]]] = []
    unread: list[str] = []
    generated = total = 0
    for rel in walk.files:
        source = _bundle.read_source(rel)
        if source is None:
            unread.append(rel)
        elif is_generated(source):
            generated += 1
        else:
            lines = significant(source)
            total += len(lines)
            if total > MAX_LINES:
                raise CheckError(f"more than {MAX_LINES} lines to compare; narrow the paths")
            names.append(rel)
            files.append(lines)
    if not walk.files:
        return Result([], 0, "files", "no source files found to compare")
    if total > MAX_LINES:
        raise CheckError(f"more than {MAX_LINES} lines to compare; narrow the paths")

    found = blocks(files, width)
    findings: list[dict[str, Any]] = []
    for key in drop_contained(found):
        fi, start, length = key
        lines = files[fi]
        first, last = lines[start][0], lines[start + length - 1][0]
        partners = sorted({(names[pf], files[pf][ps][0]) for pf, ps in found[key]})
        shown = ", ".join(f"{p}:{n}" for p, n in partners[:3])
        more = f" and {len(partners) - 3} more" if len(partners) > 3 else ""
        anchor = _digest([t for _, t in lines[start : start + width]]).hex()
        findings.append(
            _bundle.finding(
                "duplication/duplicate-block",
                "medium" if length >= 3 * width else "low",
                names[fi],
                f"{length} duplicated lines also appear in {shown}{more}",
                line=first,
                end_line=last,
                context=f"duplicate block starting {anchor}",
                guidance="Extract the shared code, or exclude this path if the copy is intended.",
                confidence="medium",
            )
        )
    note = f"{len(names)} files compared, at least {width} identical lines"
    if generated:
        note += f"; {generated} generated files left out"
    return _bundle.scan_result(findings, walk, len(names), unread, detail=note)


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
