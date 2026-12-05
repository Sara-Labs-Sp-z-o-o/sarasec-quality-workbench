"""Classify head findings as new, regressed or existing against a base run.

A module is compared only when the base result is comparable: it completed with analyzed
units, ran the same engine and version, came from the same plugin package and configuration,
and measured the same unit. Otherwise its findings stay ``unclassified``. A tool upgrade or a
configuration change is never allowed to turn existing debt into "new" or hide a regression.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from sarasec.baseline.lines import LineMap
from sarasec.findings.models import (
    BaselineRelation,
    Finding,
    ModuleResult,
    ModuleStatus,
    RunRecord,
)

_COMPARABLE = frozenset({ModuleStatus.PASSED, ModuleStatus.FINDINGS})


@dataclass(frozen=True)
class ResolvedFinding:
    module: str
    finding: Finding


@dataclass(frozen=True)
class ModuleComparison:
    key: str
    compatible: bool
    reason: str | None = None


@dataclass(frozen=True)
class Comparison:
    record: RunRecord
    modules: tuple[ModuleComparison, ...]
    resolved: tuple[ResolvedFinding, ...]
    # Why a finding counts as regressed, keyed by (module key, fingerprint).
    regressions: dict[tuple[str, str], str] = field(default_factory=dict)
    # Findings with an occurrence the baseline did not approve, keyed the same way.
    replaced: frozenset[tuple[str, str]] = frozenset()

    def incompatible(self) -> tuple[ModuleComparison, ...]:
        return tuple(m for m in self.modules if not m.compatible)


def incompatibility(base: ModuleResult | None, head: ModuleResult) -> str | None:
    """Why the base result cannot be compared with the head result, or None if it can."""
    if base is None:
        return "the baseline has no result for this module"
    if base.status not in _COMPARABLE:
        return f"the baseline result for this module is {base.status.value}"
    if base.coverage is None or base.coverage.analyzed == 0:
        return "the baseline analyzed nothing for this module"
    if base.engine != head.engine:
        return f"engine changed ({base.engine} -> {head.engine})"
    if base.engine_version != head.engine_version:
        return f"engine version changed ({base.engine_version} -> {head.engine_version})"
    if (base.plugin is None) != (head.plugin is None):
        return "the module is served by a different implementation than in the baseline"
    if base.plugin is not None and head.plugin is not None:
        for name in ("plugin_id", "check_id", "plugin_version", "package_digest", "config_digest"):
            if getattr(base.plugin, name) != getattr(head.plugin, name):
                return f"plugin {name.replace('_', ' ')} changed"
    if head.coverage is not None and base.coverage.unit != head.coverage.unit:
        return f"coverage unit changed ({base.coverage.unit} -> {head.coverage.unit})"
    return None


def _order(finding: Finding) -> tuple[str, int, str]:
    return (finding.path, finding.span.line_start if finding.span else 0, finding.fingerprint)


def _lines(finding: Finding) -> list[int | None]:
    return sorted((p.get("line") for p in finding.provenance), key=lambda n: (n is None, n or 0))


def _occurrence_change(
    head: Finding, base: Finding, lines: LineMap | None
) -> tuple[str | None, bool]:
    """Why the head has an occurrence the baseline did not approve, as ``(reason, replaced)``.

    Occurrences are the places the tool reported one fingerprint. More than before is always a
    regression. With a line diff, every head occurrence must sit on an unchanged baseline line.
    Without one, line numbers cannot separate a moved occurrence from a replaced one: a single
    occurrence is allowed to move (the documented identity rule), several must have shifted
    together, and anything else is treated as changed.

    ``replaced`` is true when an occurrence is not one the baseline had, beyond any increase in
    their number. A waiver approved the occurrences it saw, so it never covers a replacement.
    A diff that could not be read is no evidence: it fails closed.
    """
    n_head, n_base = head.occurrence_count, base.occurrence_count
    if lines is not None and not lines.reliable:
        return "the supplied line diff could not be read reliably", True
    head_lines, base_lines = _lines(head), _lines(base)
    unknown = None in head_lines or None in base_lines or len(head_lines) != n_head
    rose = f"occurrences rose from {n_base} to {n_head}" if n_head > n_base else None
    if lines is not None and not unknown and len(base_lines) == n_base:
        mapped = [lines.base_to_head(head.path, line) for line in base_lines if line is not None]
        remaining = [m for m in mapped if m is not None]
        fresh = []
        for line in head_lines:
            if line in remaining:
                remaining.remove(line)
            else:
                fresh.append(line)
        replaced = len(fresh) > max(0, n_head - n_base)
        if rose:
            return rose, replaced
        if fresh:
            return f"{len(fresh)} occurrence(s) are not on an unchanged baseline line", True
        return None, False
    if rose:
        return rose, False
    if n_head == 1:
        return None, False
    if unknown or len(base_lines) != n_base:
        return "occurrence locations are unknown, so a replacement cannot be ruled out", True
    known_base = [b for b in base_lines if b is not None]
    first = head_lines[0]
    assert first is not None
    for shift in {first - b for b in known_base}:
        if all(h is not None and h - shift in known_base for h in head_lines):
            return None, False
    return (
        "occurrence locations changed without a line diff, so a replacement cannot be ruled out",
        True,
    )


def _relation(
    head: Finding, base: Finding, lines: LineMap | None
) -> tuple[BaselineRelation, str | None, bool]:
    change, replaced = _occurrence_change(head, base, lines)
    if head.severity.rank > base.severity.rank:
        why = f"severity rose from {base.severity.value} to {head.severity.value}"
        return BaselineRelation.REGRESSED, why, replaced
    if change is not None:
        return BaselineRelation.REGRESSED, change, replaced
    return BaselineRelation.EXISTING, None, False


def _rename_path_preserved(finding: Finding) -> bool:
    """A lossy path cannot establish a rename. Accept older evidence without this field."""
    return all(item.get("path_preserved") is not False for item in finding.provenance)


def _compare_findings(
    head: tuple[Finding, ...],
    base: tuple[Finding, ...],
    renames: Mapping[str, str],
    lines: LineMap | None,
) -> tuple[tuple[Finding, ...], tuple[Finding, ...], dict[str, str], frozenset[str]]:
    """Return the head findings with relations set, the base findings with no counterpart, the
    reason each regression is one and the fingerprints whose occurrences were replaced."""
    base_by_fingerprint = {f.fingerprint: f for f in base}
    matched: set[str] = set()
    relations: dict[str, tuple[BaselineRelation, str | None, bool]] = {}
    for finding in head:
        counterpart = base_by_fingerprint.get(finding.fingerprint)
        if counterpart is not None:
            matched.add(counterpart.fingerprint)
            relations[finding.fingerprint] = _relation(finding, counterpart, lines)

    free_base = sorted((f for f in base if f.fingerprint not in matched), key=_order)
    for finding in sorted((f for f in head if f.fingerprint not in relations), key=_order):
        old_path = renames.get(finding.path)
        pair = None
        if old_path is not None and _rename_path_preserved(finding):
            pair = next(
                (
                    b
                    for b in free_base
                    if b.path == old_path
                    and _rename_path_preserved(b)
                    and b.rule_id == finding.rule_id
                    and (b.symbol or "") == (finding.symbol or "")
                    and b.message == finding.message
                ),
                None,
            )
        if pair is None:
            relations[finding.fingerprint] = (BaselineRelation.NEW, None, False)
        else:
            free_base.remove(pair)
            matched.add(pair.fingerprint)
            relations[finding.fingerprint] = _relation(finding, pair, lines)

    classified = tuple(
        f.model_copy(update={"baseline_relation": relations[f.fingerprint][0]}) for f in head
    )
    reasons = {fp: why for fp, (_, why, _) in relations.items() if why}
    replaced = frozenset(fp for fp, (_, _, swapped) in relations.items() if swapped)
    return classified, tuple(f for f in base if f.fingerprint not in matched), reasons, replaced


def classify(
    head: RunRecord,
    base: RunRecord | None,
    *,
    renames: Mapping[str, str] | None = None,
    lines: LineMap | None = None,
    unusable_reason: str | None = None,
) -> Comparison:
    """Set ``baseline_relation`` on every finding of ``head`` that can be compared.

    ``unusable_reason`` marks a baseline that exists but is not trusted (for example its head
    revision is not this run's base revision); nothing is then compared.
    """
    base_modules = (
        {m.key: m for m in base.modules} if base is not None and not unusable_reason else {}
    )
    modules: list[ModuleResult] = []
    comparisons: list[ModuleComparison] = []
    resolved: list[ResolvedFinding] = []
    regressions: dict[tuple[str, str], str] = {}
    replaced: set[tuple[str, str]] = set()
    for module in head.modules:
        if not module.findings and module.status not in _COMPARABLE:
            comparisons.append(ModuleComparison(module.key, False, "module did not complete"))
            modules.append(module)
            continue
        why: str | None
        if unusable_reason or base is None:
            why = unusable_reason or "no baseline was supplied"
        else:
            why = incompatibility(base_modules.get(module.key), module)
        if why is not None:
            comparisons.append(ModuleComparison(module.key, False, why))
            modules.append(module)
            continue
        base_module = base_modules[module.key]
        classified, gone, why_regressed, swapped = _compare_findings(
            module.findings, base_module.findings, renames or {}, lines
        )
        regressions.update({(module.key, fp): why for fp, why in why_regressed.items()})
        replaced.update((module.key, fp) for fp in swapped)
        modules.append(module.model_copy(update={"findings": classified}))
        comparisons.append(ModuleComparison(module.key, True))
        if module.status in _COMPARABLE:
            resolved.extend(ResolvedFinding(module.key, f) for f in gone)
    return Comparison(
        record=head.model_copy(update={"modules": tuple(modules)}),
        modules=tuple(comparisons),
        resolved=tuple(resolved),
        regressions=regressions,
        replaced=frozenset(replaced),
    )
