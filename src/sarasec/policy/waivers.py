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


def names(waiver: Waiver, module_key: str, finding: Finding) -> bool:
    """Whether the waiver's scope selects this finding, before its occurrence bound is applied."""
    if waiver.module != module_key:
        return False
    if waiver.fingerprint is not None:
        return waiver.fingerprint == finding.fingerprint
    return (
        waiver.rule_id == finding.rule_id
        and waiver.path is not None
        and path_matches(waiver.path, finding.path)
    )


def exceeds(waiver: Waiver, module_key: str, finding: Finding, replaced: bool = False) -> bool:
    """A fingerprint waiver selects the finding but it has more occurrences than approved, or
    an occurrence other than the ones the baseline had (``replaced``)."""
    return (
        waiver.fingerprint is not None
        and names(waiver, module_key, finding)
        and (replaced or finding.occurrence_count > waiver.occurrences)
    )


def matches(waiver: Waiver, module_key: str, finding: Finding, replaced: bool = False) -> bool:
    """Whether the waiver covers the finding. Rule and path waivers cover a whole class of
    findings; a fingerprint waiver covers only the occurrences it approved."""
    return names(waiver, module_key, finding) and not exceeds(waiver, module_key, finding, replaced)


def state(waiver: Waiver, today: date) -> str:
    """`applied` here means "in force"; unused is decided later from whether anything matched."""
    if today < waiver.created:
        return "not_yet_valid"
    if today > waiver.expires:
        return "expired"
    return "applied"
