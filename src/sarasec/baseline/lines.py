"""Map baseline line numbers to head line numbers from `git diff -U0 -M BASE HEAD`.

With the diff, an occurrence of a finding is *existing* only if it sits on an unchanged
baseline line. Without it, line numbers alone cannot tell a moved occurrence from a replaced
one, and the differ falls back to cautious rules.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from sarasec.findings.normalizer import normalize_path

MAX_DIFF_BYTES = 8 * 1024 * 1024
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_INVALID_HEADER = re.compile(r"[\x00\ud800-\udfff]")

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


_GIT_METADATA = (
    "old mode ", "new mode ", "new file mode ", "deleted file mode ",
    "similarity index ", "dissimilarity index ", "Binary files ",
)  # fmt: skip
_INDEX = re.compile(r"index ([a-f0-9]{4,64})\.\.([a-f0-9]{4,64})(?: [0-7]{6})?")
_EMPTY_BLOBS = (
    hashlib.sha1(b"blob 0\0", usedforsecurity=False).hexdigest(),
    hashlib.sha256(b"blob 0\0").hexdigest(),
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


def decode_git_path(raw: str) -> str | None:
    """A path as git prints it: quoted when it has unusual characters, otherwise raw."""
    if _INVALID_HEADER.search(raw):
        return None
    return _unquote(raw) if raw.startswith('"') else raw


def _header_token(raw: str) -> str:
    return raw.rstrip("\t") if raw.startswith('"') else raw.split("\t", 1)[0]


def _path(raw: str, prefix: str, *, strict: bool = False) -> str | None:
    """A path from a ---/+++ line: drop the trailing tab git adds after names with spaces."""
    name = decode_git_path(_header_token(raw))
    if name is None or not name.startswith(prefix) or (strict and "\\" in name):
        return None
    return normalize_path(name[len(prefix) :])


def _rename_path(raw: str, *, strict: bool) -> str | None:
    name = decode_git_path(raw)
    if name is None:
        return None
    path = normalize_path(name)
    return None if strict and path != name else path


def _rename_header_token(raw: str, prefix: str) -> str:
    return f'"{prefix}/{raw[1:]}' if raw.startswith('"') else f"{prefix}/{raw}"


def _change_prefix(token: str, prefix: str) -> str:
    return f'"{prefix}/{token[3:]}' if token.startswith('"') else f"{prefix}/{token[2:]}"


def _text_header_matches(header: str, old: str, new: str) -> bool:
    if old == "/dev/null" and new == "/dev/null":
        return False
    if old == "/dev/null":
        old = _change_prefix(new, "a")
    if new == "/dev/null":
        new = _change_prefix(old, "b")
    return header == f"{old} {new}"


def _complete_non_text_section(metadata: set[str], hashes: tuple[str, str] | None) -> bool:
    if "Binary files " in metadata:
        return True
    if hashes is None:
        return {"old mode ", "new mode "} <= metadata or {
            "similarity index 100%",
            "rename",
        } <= metadata
    old, new = hashes
    if "new file mode " in metadata and set(old) == {"0"}:
        return any(blob.startswith(new) for blob in _EMPTY_BLOBS)
    if "deleted file mode " in metadata and set(new) == {"0"}:
        return any(blob.startswith(old) for blob in _EMPTY_BLOBS)
    return False


def parse_diff(text: str, *, strict: bool = False) -> LineMap:
    """Parse `git diff -U0 -M` output. Paths git quoted are decoded. Anything that still cannot
    be read, such as a malformed quoted path or one outside the repository, marks the map
    unreliable: a diff that is partly unreadable is not evidence about any file.

    Strict mode requires complete zero-context Git sections for changed-line evidence.
    """
    files: dict[str, list[Hunk]] = {}
    added: set[str] = set()
    renames: dict[str, str] = {}
    rename_sources: set[str] = set()
    reliable = True
    current: str | None = None
    from_dev_null = False
    rename_from: str | None = None
    rename_token = ""
    header = old_token = ""
    metadata: set[str] = set()
    hashes: tuple[str, str] | None = None
    in_file = has_old_path = has_pair = saw_hunk = False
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
            if strict and not saw_hunk:
                reliable = False
            continue
        if strict and (old_remaining or new_remaining):
            reliable = False
        old_remaining = new_remaining = 0
        hunk = _HUNK.match(line)
        if strict and _INVALID_HEADER.search(line, endpos=hunk.end() if hunk else len(line)):
            reliable = False
            continue
        if line.startswith("diff --git "):
            if strict and in_file and not saw_hunk:
                reliable &= not has_old_path and _complete_non_text_section(metadata, hashes)
            header = line[len("diff --git ") :]
            if strict and (
                not header.startswith(("a/", '"a/'))
                or (" b/" not in header and ' "b/' not in header)
            ):
                reliable = False
            in_file = True
            metadata.clear()
            hashes = None
            has_old_path = has_pair = saw_hunk = deleted = False
            old_end = new_end = 0
            current, from_dev_null, rename_from = None, False, None
            rename_token = ""
        elif line.startswith("rename from "):
            if strict and not in_file:
                reliable = False
            rename_token = line[len("rename from ") :]
            rename_from = _rename_path(rename_token, strict=strict)
            if rename_from is None:
                reliable = False
        elif line.startswith("rename to "):
            if strict and not in_file:
                reliable = False
            metadata.add("rename")
            destination = line[len("rename to ") :]
            new = _rename_path(destination, strict=strict)
            recorded_move = (
                f"{_rename_header_token(rename_token, 'a')} "
                f"{_rename_header_token(destination, 'b')}"
            )
            if new is None or rename_from is None:
                reliable = False
            elif strict and (
                new == rename_from
                or new in renames
                or rename_from in rename_sources
                or header != recorded_move
            ):
                reliable = False
            else:
                renames[new] = rename_from
                rename_sources.add(rename_from)
        elif line.startswith("--- "):
            if strict and (not in_file or has_old_path):
                reliable = False
            has_old_path = True
            old_token = _header_token(line[4:])
            from_dev_null = old_token == "/dev/null"
            if not from_dev_null and _path(line[4:], "a/", strict=strict) is None:
                reliable = False
        elif line.startswith("+++ "):
            target = _header_token(line[4:])
            if strict and (
                not has_old_path or has_pair or not _text_header_matches(header, old_token, target)
            ):
                reliable = False
            has_pair = True
            if target == "/dev/null":
                deleted = True
                current = None  # a deleted file has no head lines
                continue
            current = _path(line[4:], "b/", strict=strict)
            if current is None:
                reliable = False
            elif from_dev_null:
                added.add(current)
        elif hunk is not None:
            try:
                old_start, old_count, new_start, new_count = (
                    int(group) if group is not None else 1 for group in hunk.groups()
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
            if not in_file or has_old_path:
                reliable = False
            elif (index := _INDEX.fullmatch(line)) is not None and hashes is None:
                hashes = index[1], index[2]
            elif line == "similarity index 100%":
                metadata.add(line)
            elif (
                prefix := next((p for p in _GIT_METADATA if line.startswith(p)), None)
            ) is not None:
                metadata.add(prefix)
            else:
                reliable = False
    if strict:
        if old_remaining or new_remaining:
            reliable = False
        if in_file and not saw_hunk:
            reliable &= not has_old_path and _complete_non_text_section(metadata, hashes)
    return LineMap(
        files={p: tuple(h) for p, h in files.items()},
        added=frozenset(added),
        renames=renames,
        reliable=reliable,
    )
