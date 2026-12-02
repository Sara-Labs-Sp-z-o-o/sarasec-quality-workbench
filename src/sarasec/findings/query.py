"""Match exact finding fields and an optional free-text search."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass

from sarasec.findings.models import Finding

_FIELDS: dict[str, Callable[[str, Finding], str]] = {
    "severity": lambda _module, finding: finding.severity.value,
    "confidence": lambda _module, finding: finding.confidence.value,
    "module": lambda module, _finding: module,
    "category": lambda _module, finding: finding.category,
    "rule": lambda _module, finding: finding.rule_id,
    "path": lambda _module, finding: finding.path,
    "engine": lambda _module, finding: finding.engine,
    "baseline": lambda _module, finding: finding.baseline_relation.value,
    "verification": lambda _module, finding: finding.verification_status.value,
}


@dataclass(frozen=True)
class FindingQuery:
    filters: tuple[tuple[str, str], ...]
    text: str

    @classmethod
    def parse(cls, query: str) -> FindingQuery:
        """Read leading field:value tokens and leave the remaining text intact."""
        remaining = query.strip()
        filters: list[tuple[str, str]] = []
        while remaining:
            token, *tail = remaining.split(maxsplit=1)
            if token == "--" and tail:
                remaining = tail[0]
                break
            raw_field, separator, unquoted = token.partition(":")
            field = raw_field.casefold()
            if field not in _FIELDS or not separator or not unquoted:
                break
            if unquoted.startswith('"'):
                quoted = remaining[len(raw_field) + 1 :]
                try:
                    value, end = json.JSONDecoder().raw_decode(quoted)
                except json.JSONDecodeError:
                    break
                after = quoted[end:]
                if not isinstance(value, str) or not value or (after and not after[0].isspace()):
                    break
                remaining = after.lstrip()
            else:
                value = unquoted
                remaining = tail[0] if tail else ""
            filters.append((field, value.casefold()))
        return cls(tuple(filters), remaining.casefold())

    def matches(self, module: str, finding: Finding, clean: Callable[[str], str]) -> bool:
        if any(
            clean(_FIELDS[field](module, finding)).casefold() != value
            for field, value in self.filters
        ):
            return False
        return not self.text or self.text in " ".join(
            clean(value).casefold()
            for value in (
                module,
                finding.category,
                finding.rule_id,
                finding.path,
                finding.message,
                finding.engine,
                finding.severity.value,
                finding.baseline_relation.value,
                finding.verification_status.value,
            )
        )
