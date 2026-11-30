"""Match exact finding fields and an optional free-text search."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from sarasec.findings.models import Finding

_FIELDS: dict[str, Callable[[str, Finding], str]] = {
    "severity": lambda _module, finding: finding.severity.value,
    "confidence": lambda _module, finding: finding.confidence.value,
    "module": lambda module, _finding: module,
    "baseline": lambda _module, finding: finding.baseline_relation.value,
    "verification": lambda _module, finding: finding.verification_status.value,
}


@dataclass(frozen=True)
class FindingQuery:
    filters: tuple[tuple[str, str], ...]
    text: str

    @classmethod
    def parse(cls, query: str) -> FindingQuery:
        """Read leading field:value tokens, then keep the remaining search text intact."""
        remaining = query.strip()
        filters: list[tuple[str, str]] = []
        while remaining:
            token, *tail = remaining.split(maxsplit=1)
            if token == "--" and tail:
                remaining = tail[0]
                break
            field, separator, value = token.casefold().partition(":")
            if field not in _FIELDS or not separator or not value:
                break
            filters.append((field, value))
            remaining = tail[0] if tail else ""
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
                finding.rule_id,
                finding.path,
                finding.message,
                finding.engine,
                finding.severity.value,
                finding.baseline_relation.value,
                finding.verification_status.value,
            )
        )
