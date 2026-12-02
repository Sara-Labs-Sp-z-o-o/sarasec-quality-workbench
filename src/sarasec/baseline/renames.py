"""Rename maps from `git diff --name-status -M`, so a moved file does not look like new debt."""

from __future__ import annotations

import re
from collections import Counter

from sarasec.baseline.lines import decode_git_path
from sarasec.findings.normalizer import normalize_path

MAX_RENAME_BYTES = 1024 * 1024


def parse_renames(text: str) -> dict[str, str]:
    """Return {new_path: old_path} for the rename lines of `git diff --name-status -M`.

    Only valid `R<score>\\told\\tnew` lines with an unambiguous one-to-one mapping count.
    """
    pairs: set[tuple[str, str]] = set()
    for line in text.split("\n"):
        parts = line.removesuffix("\r").split("\t")
        if len(parts) != 3 or not re.fullmatch(r"R[0-9]{1,3}", parts[0]) or int(parts[0][1:]) > 100:
            continue
        raw_old, raw_new = decode_git_path(parts[1]), decode_git_path(parts[2])
        if (
            raw_old is None
            or raw_new is None
            or any("\\" in path or not path.isprintable() for path in (raw_old, raw_new))
        ):
            continue
        old, new = normalize_path(raw_old), normalize_path(raw_new)
        if old is None or new is None or (old, new) != (raw_old, raw_new) or old == new:
            continue
        pairs.add((new, old))
    destinations = Counter(new for new, _ in pairs)
    sources = Counter(old for _, old in pairs)
    return {new: old for new, old in sorted(pairs) if destinations[new] == sources[old] == 1}
