"""Matching of waivers against findings."""

from __future__ import annotations

import re
from datetime import date
from functools import lru_cache

from sarasec.config.schema import Waiver
from sarasec.findings.models import Finding


@lru_cache(maxsize=256)
def _glob(pattern: str) -> re.Pattern[str]:
    """`**` crosses directories, `*` and `?` stay within one path segment, `[` is literal."""
    out: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def path_matches(pattern: str, path: str) -> bool:
    return _glob(pattern).match(path) is not None


def matches(waiver: Waiver, module_key: str, finding: Finding) -> bool:
    if waiver.module != module_key:
        return False
    if waiver.fingerprint is not None:
        return waiver.fingerprint == finding.fingerprint
    return (
        waiver.rule_id == finding.rule_id
        and waiver.path is not None
        and path_matches(waiver.path, finding.path)
    )


def state(waiver: Waiver, today: date) -> str:
    """`applied` here means "in force"; unused is decided later from whether anything matched."""
    if today < waiver.created:
        return "not_yet_valid"
    if today > waiver.expires:
        return "expired"
    return "applied"
