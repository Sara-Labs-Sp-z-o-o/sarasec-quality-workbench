"""Select redacted added lines from an explicitly scoped review patch."""

from __future__ import annotations

import re
from typing import Any

from sarasec.advisory import contract
from sarasec.advisory.contract import AdviceError
from sarasec.findings.redaction import redact

MAX_DIFF_BYTES = 4096
_HEADER = re.compile(r"diff --git a/([A-Za-z0-9_./-]+) b/\1\Z")
_HUNK = re.compile(r"@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@(?: .*)?\Z")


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
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        raise AdviceError("the review patch must be UTF-8") from None
    additions: dict[str, list[str]] = {}
    current: str | None = None
    in_hunk = False
    saw_old = saw_new = False
    for line in lines:
        if match := _HEADER.fullmatch(line):
            current = match[1]
            if current not in handles or current in additions:
                raise AdviceError("review patch paths must match selected quality findings")
            additions[current] = []
            in_hunk = False
            saw_old = saw_new = False
        elif current is None:
            raise AdviceError("the review patch must use unquoted Git paths")
        elif _HUNK.fullmatch(line) and saw_old and saw_new:
            in_hunk = True
        elif in_hunk and line.startswith("+"):
            additions[current].append(line[1:])
        elif in_hunk and line.startswith(("-", " ", "\\ No newline at end of file")):
            continue
        elif not in_hunk and line == f"--- a/{current}":
            saw_old = True
        elif not in_hunk and line == f"+++ b/{current}":
            saw_new = True
        elif not in_hunk and line.startswith("index "):
            continue
        else:
            raise AdviceError(
                "the review patch must contain modified text files with unified hunks"
            )
    if not additions or any(not rows for rows in additions.values()):
        raise AdviceError("each scoped patch must contain at least one added line")
    return [
        {"refs": handles[path], "added_lines": redact("\n".join(rows), max_len=None)}
        for path, rows in additions.items()
    ]
