"""Map baseline line numbers to head line numbers from `git diff -U0 -M BASE HEAD`.

With the diff, an occurrence of a finding is *existing* only if it sits on an unchanged
baseline line. Without it, line numbers alone cannot tell a moved occurrence from a replaced
one, and the differ falls back to cautious rules.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from sarasec.findings.normalizer import normalize_path

MAX_DIFF_BYTES = 8 * 1024 * 1024
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

# (old_start, old_count, new_start, new_count)
Hunk = tuple[int, int, int, int]


@dataclass(frozen=True)
class LineMap:
    files: dict[str, tuple[Hunk, ...]] = field(default_factory=dict)  # keyed by head path
    added: frozenset[str] = frozenset()
    renames: dict[str, str] = field(default_factory=dict)  # head path -> base path
    reliable: bool = True

    def base_to_head(self, head_path: str, line: int) -> int | None:
        """Where baseline ``line`` of the file now at ``head_path`` is in the head, or None if
        that line was changed or removed (or the file is new)."""
        if head_path in self.added:
            return None
        offset = 0
        for old_start, old_count, _new_start, new_count in self.files.get(head_path, ()):
            last_old = old_start + old_count - 1 if old_count else old_start
            if line > last_old:
                offset += new_count - old_count
            elif old_count and line >= old_start:
                return None
            else:
                break
        return line + offset


def _path(raw: str, prefix: str) -> str | None:
    """A path from a ---/+++ line: drop the trailing tab git adds after names with spaces."""
    raw = raw.split("\t", 1)[0]
    if raw.startswith('"') or not raw.startswith(prefix):
        return None
    return normalize_path(raw[len(prefix) :])


def parse_diff(text: str) -> LineMap:
    """Parse `git diff -U0 -M` output. Anything it cannot read reliably, such as a path git
    quoted, marks the map unreliable so the differ stays cautious instead of guessing."""
    files: dict[str, list[Hunk]] = {}
    added: set[str] = set()
    renames: dict[str, str] = {}
    reliable = True
    current: str | None = None
    from_dev_null = False
    rename_from: str | None = None
    for line in text.splitlines():
        if line.startswith("diff --git "):
            current, from_dev_null, rename_from = None, False, None
            if '"' in line:
                reliable = False
        elif line.startswith("rename from "):
            rename_from = normalize_path(line[len("rename from ") :])
            if rename_from is None or line[len("rename from ") :].startswith('"'):
                reliable = False
        elif line.startswith("rename to "):
            new = normalize_path(line[len("rename to ") :])
            if new is None or rename_from is None or line[len("rename to ") :].startswith('"'):
                reliable = False
            else:
                renames[new] = rename_from
        elif line.startswith("--- "):
            from_dev_null = line[4:].split("\t", 1)[0] == "/dev/null"
            if not from_dev_null and _path(line[4:], "a/") is None:
                reliable = False
        elif line.startswith("+++ "):
            target = line[4:].split("\t", 1)[0]
            if target == "/dev/null":
                current = None  # a deleted file has no head lines
                continue
            current = _path(line[4:], "b/")
            if current is None:
                reliable = False
            elif from_dev_null:
                added.add(current)
        elif current is not None and (match := _HUNK.match(line)):
            old_start, old_count, new_start, new_count = (
                int(g) if g is not None else 1 for g in match.groups()
            )
            files.setdefault(current, []).append((old_start, old_count, new_start, new_count))
    return LineMap(
        files={p: tuple(h) for p, h in files.items()},
        added=frozenset(added),
        renames=renames,
        reliable=reliable,
    )
