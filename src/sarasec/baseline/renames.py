"""Rename maps from `git diff --name-status -M`, so a moved file does not look like new debt."""

from __future__ import annotations

from sarasec.findings.normalizer import normalize_path

MAX_RENAME_BYTES = 1024 * 1024


def parse_renames(text: str) -> dict[str, str]:
    """Return {new_path: old_path} for the rename lines of `git diff --name-status -M`.

    Only `R<score>\\told\\tnew` lines count. Anything else, including paths git quoted because
    they hold unusual characters, is ignored: an unmapped path is classified as new, never as
    existing, so a malformed line can only make the verdict stricter.
    """
    mapping: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) != 3 or not parts[0].startswith("R") or not parts[0][1:].isdigit():
            continue
        if parts[1].startswith('"') or parts[2].startswith('"'):
            continue  # git quotes paths with unusual characters; they cannot be mapped reliably
        old, new = normalize_path(parts[1]), normalize_path(parts[2])
        if old is None or new is None or old == new:
            continue
        mapping[new] = old
    return mapping
