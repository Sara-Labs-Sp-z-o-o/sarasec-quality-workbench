"""Select redacted added lines from an explicitly scoped review patch."""

from __future__ import annotations

import re
from typing import Any

from sarasec.advisory import contract
from sarasec.advisory.contract import AdviceError
from sarasec.findings.redaction import redact

MAX_DIFF_BYTES = 4096
_HEADER = re.compile(r"diff --git a/([A-Za-z0-9_./-]+) b/\1\Z")
_HUNK = re.compile(r"@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@(?: .*)?\Z")
_INDEX = re.compile(r"index [0-9a-f]{4,64}\.\.[0-9a-f]{4,64} 100(?:644|755)\Z")


def excerpts(
    raw: bytes, selected: list[dict[str, Any]], allowed_paths: list[str]
) -> list[dict[str, Any]]:
    if len(raw) > MAX_DIFF_BYTES:
        raise AdviceError("the review patch exceeds 4 KiB")
    allowed = {contract.path(path) for path in allowed_paths}
    handles: dict[str, list[str]] = {}
    for row in selected:
        if row["path"] in allowed and row["module"].startswith("quality."):
            handles.setdefault(row["path"], []).append(row["ref"])
    try:
        lines = raw.decode("utf-8").removesuffix("\n").split("\n")
    except UnicodeDecodeError:
        raise AdviceError("the review patch must be UTF-8") from None
    additions: dict[str, list[str]] = {}
    current: str | None = None
    in_hunk = False
    saw_index = saw_old = saw_new = False
    old = new = 0
    invalid = AdviceError("the review patch must contain complete unified hunks of regular files")
    for logical_line in lines:
        line = logical_line.removesuffix("\r")
        if in_hunk and line == "\\ No newline at end of file":
            continue
        if old or new:
            assert current is not None
            if line.startswith("+") and new:
                additions[current].append(line[1:])
                new -= 1
            elif line.startswith("-") and old:
                old -= 1
            elif line.startswith(" ") and old and new:
                old -= 1
                new -= 1
            else:
                raise invalid
            continue
        if match := _HEADER.fullmatch(line):
            current = match[1]
            if current not in handles or current in additions:
                raise AdviceError("review patch paths must match selected quality findings")
            additions[current] = []
            in_hunk = False
            saw_index = saw_old = saw_new = False
        elif current is None:
            raise AdviceError("the review patch must use unquoted Git paths")
        elif (hunk := _HUNK.fullmatch(line)) and saw_index and saw_old and saw_new:
            in_hunk = True
            old = int(hunk[1] or "1")
            new = int(hunk[2] or "1")
        elif not in_hunk and line == f"--- a/{current}":
            saw_old = True
        elif not in_hunk and line == f"+++ b/{current}":
            saw_new = True
        elif not in_hunk and _INDEX.fullmatch(line):
            saw_index = True
        else:
            raise invalid
    if old or new:
        raise invalid
    if not additions or any(not rows for rows in additions.values()):
        raise AdviceError("each scoped patch must contain at least one added line")
    return [
        {"refs": handles[path], "added_lines": redact("\n".join(rows), max_len=None)}
        for path, rows in additions.items()
    ]


def reject_echoes(advice: list[dict[str, str]], exposed: list[dict[str, Any]]) -> None:
    lines = {
        line.strip()
        for chunk in exposed
        for line in chunk["added_lines"].split("\n")
        if line.strip()
    }
    for item in advice:
        text = item["advice"].strip()
        if text in lines or any(len(line) >= 8 and line in text for line in lines):
            raise AdviceError("model advice quotes an approved patch line")
