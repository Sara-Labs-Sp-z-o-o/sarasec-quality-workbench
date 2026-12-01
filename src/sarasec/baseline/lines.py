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


# Extended Git headers for regular, renamed, mode-only and binary file sections.
_GIT_METADATA = (
    "index ",
    "old mode ",
    "new mode ",
    "new file mode ",
    "deleted file mode ",
    "similarity index ",
    "dissimilarity index ",
    "Binary files ",
)


_ESCAPES = {"a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11, "\\": 92, '"': 34}


def _unquote(raw: str) -> str | None:
    """Decode a path git printed in C-style quotes (non-ASCII and special bytes), or None if it
    is not a well-formed quoted string."""
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"':
        return None
    body, out, i = raw[1:-1], bytearray(), 0
    while i < len(body):
        ch = body[i]
        if ch == '"':
            return None
        if ch != "\\":
            out += ch.encode("utf-8")
            i += 1
        elif body[i + 1 : i + 2] in _ESCAPES:
            out.append(_ESCAPES[body[i + 1]])
            i += 2
        elif re.fullmatch(r"[0-3][0-7]{2}", body[i + 1 : i + 4]):
            out.append(int(body[i + 1 : i + 4], 8))
            i += 4
        else:
            return None
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _name(raw: str) -> str | None:
    """A path as git prints it: quoted when it has unusual characters, otherwise raw."""
    return _unquote(raw) if raw.startswith('"') else raw


def _path(raw: str, prefix: str) -> str | None:
    """A path from a ---/+++ line: drop the trailing tab git adds after names with spaces."""
    name = _name(raw.rstrip("\t") if raw.startswith('"') else raw.split("\t", 1)[0])
    if name is None or not name.startswith(prefix):
        return None
    return normalize_path(name[len(prefix) :])


def parse_diff(text: str, *, strict: bool = False) -> LineMap:
    """Parse `git diff -U0 -M` output. Paths git quoted are decoded. Anything that still cannot
    be read, such as a malformed quoted path or one outside the repository, marks the map
    unreliable: a diff that is partly unreadable is not evidence about any file.

    Strict mode requires complete zero-context Git sections for changed-line evidence.
    """
    files: dict[str, list[Hunk]] = {}
    added: set[str] = set()
    renames: dict[str, str] = {}
    reliable = True
    current: str | None = None
    from_dev_null = False
    rename_from: str | None = None
    in_file = has_metadata = has_old_path = has_pair = saw_hunk = False
    old_end = new_end = old_remaining = new_remaining = 0
    deleted = False
    for raw_line in text.split("\n"):
        line = raw_line.removesuffix("\r")
        if old_remaining and line.startswith("-"):
            old_remaining -= 1
            continue
        if new_remaining and line.startswith("+"):
            new_remaining -= 1
            continue
        if old_remaining and new_remaining and line.startswith(" "):
            if strict:
                reliable = False
            old_remaining -= 1
            new_remaining -= 1
            continue
        if line == r"\ No newline at end of file":
            continue
        if strict and (old_remaining or new_remaining):
            reliable = False
        old_remaining = new_remaining = 0
        if line.startswith("diff --git "):
            if strict and in_file and (not has_metadata or (has_old_path and not saw_hunk)):
                reliable = False
            in_file = True
            has_metadata = has_old_path = has_pair = saw_hunk = deleted = False
            old_end = new_end = 0
            current, from_dev_null, rename_from = None, False, None
        elif line.startswith("rename from "):
            if strict and not in_file:
                reliable = False
            raw_from = _name(line[len("rename from ") :])
            rename_from = normalize_path(raw_from) if raw_from is not None else None
            if rename_from is None:
                reliable = False
        elif line.startswith("rename to "):
            if strict and not in_file:
                reliable = False
            has_metadata = True
            raw_to = _name(line[len("rename to ") :])
            new = normalize_path(raw_to) if raw_to is not None else None
            if new is None or rename_from is None:
                reliable = False
            else:
                renames[new] = rename_from
        elif line.startswith("--- "):
            if strict and (not in_file or has_old_path):
                reliable = False
            has_metadata = has_old_path = True
            from_dev_null = line[4:].split("\t", 1)[0] == "/dev/null"
            if not from_dev_null and _path(line[4:], "a/") is None:
                reliable = False
        elif line.startswith("+++ "):
            if strict and (not has_old_path or has_pair):
                reliable = False
            has_pair = True
            target = line[4:].split("\t", 1)[0]
            if target == "/dev/null":
                deleted = True
                current = None  # a deleted file has no head lines
                continue
            current = _path(line[4:], "b/")
            if current is None:
                reliable = False
            elif from_dev_null:
                added.add(current)
        elif match := _HUNK.match(line):
            try:
                old_start, old_count, new_start, new_count = (
                    int(group) if group is not None else 1 for group in match.groups()
                )
            except ValueError:
                reliable = False
                continue
            old_remaining, new_remaining = old_count, new_count
            if strict:
                old_before = old_start - bool(old_count)
                new_before = new_start - bool(new_count)
                if (
                    not has_pair
                    or not (old_count or new_count)
                    or old_before - old_end != new_before - new_end
                    or old_before < old_end
                    or (from_dev_null and (old_count or old_start))
                    or (deleted and (new_count or new_start))
                    or (current is not None and not saw_hunk and current in files)
                ):
                    reliable = False
                old_end, new_end = old_before + old_count, new_before + new_count
            saw_hunk = True
            if current is not None:
                files.setdefault(current, []).append((old_start, old_count, new_start, new_count))
        elif strict and line:
            if in_file and not has_old_path and line.startswith(_GIT_METADATA):
                has_metadata = True
            else:
                reliable = False
    if strict and (
        old_remaining
        or new_remaining
        or (in_file and (not has_metadata or (has_old_path and not saw_hunk)))
    ):
        reliable = False
    return LineMap(
        files={p: tuple(h) for p, h in files.items()},
        added=frozenset(added),
        renames=renames,
        reliable=reliable,
    )
