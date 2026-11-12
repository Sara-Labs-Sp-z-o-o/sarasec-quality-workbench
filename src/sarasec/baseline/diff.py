"""Classify head findings as new, regressed or existing against a base run.

A module is compared only when the base result is comparable: it completed with analyzed
units, ran the same engine and version, came from the same plugin package and configuration,
and measured the same unit. Otherwise its findings stay ``unclassified``. A tool upgrade or a
configuration change is never allowed to turn existing debt into "new" or hide a regression.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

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


def occurrences(finding: Finding) -> int:
    """How many places the tool reported this finding. Normalization merges findings with the
    same engine, rule, path and message into one fingerprint and keeps each place as a
    provenance entry, so the count is the number of such entries."""
    return max(1, len(finding.provenance))


def _relation(head: Finding, base: Finding) -> tuple[BaselineRelation, str | None]:
    if head.severity.rank > base.severity.rank:
        return (
            BaselineRelation.REGRESSED,
            f"severity rose from {base.severity.value} to {head.severity.value}",
        )
    if occurrences(head) > occurrences(base):
        return (
            BaselineRelation.REGRESSED,
            f"occurrences rose from {occurrences(base)} to {occurrences(head)}",
        )
    return BaselineRelation.EXISTING, None


def _compare_findings(
    head: tuple[Finding, ...], base: tuple[Finding, ...], renames: Mapping[str, str]
) -> tuple[tuple[Finding, ...], tuple[Finding, ...], dict[str, str]]:
    """Return the head findings with relations set, the base findings with no counterpart and
    the reason each regression is one (keyed by fingerprint)."""
    base_by_fingerprint = {f.fingerprint: f for f in base}
    matched: set[str] = set()
    relations: dict[str, tuple[BaselineRelation, str | None]] = {}
    for finding in head:
        counterpart = base_by_fingerprint.get(finding.fingerprint)
        if counterpart is not None:
            matched.add(counterpart.fingerprint)
            relations[finding.fingerprint] = _relation(finding, counterpart)

    free_base = sorted((f for f in base if f.fingerprint not in matched), key=_order)
    for finding in sorted((f for f in head if f.fingerprint not in relations), key=_order):
        old_path = renames.get(finding.path)
        pair = None
        if old_path is not None:
            pair = next(
                (
                    b
                    for b in free_base
                    if b.path == old_path
                    and b.rule_id == finding.rule_id
                    and (b.symbol or "") == (finding.symbol or "")
                    and b.message == finding.message
                ),
                None,
            )
        if pair is None:
            relations[finding.fingerprint] = (BaselineRelation.NEW, None)
        else:
            free_base.remove(pair)
            matched.add(pair.fingerprint)
            relations[finding.fingerprint] = _relation(finding, pair)

    classified = tuple(
        f.model_copy(update={"baseline_relation": relations[f.fingerprint][0]}) for f in head
    )
    reasons = {fp: why for fp, (_, why) in relations.items() if why}
    return classified, tuple(f for f in base if f.fingerprint not in matched), reasons


def classify(
    head: RunRecord,
    base: RunRecord | None,
    *,
    renames: Mapping[str, str] | None = None,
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
        classified, gone, why_regressed = _compare_findings(
            module.findings, base_module.findings, renames or {}
        )
        regressions.update({(module.key, fp): why for fp, why in why_regressed.items()})
        modules.append(module.model_copy(update={"findings": classified}))
        comparisons.append(ModuleComparison(module.key, True))
        if module.status in _COMPARABLE:
            resolved.extend(ResolvedFinding(module.key, f) for f in gone)
    return Comparison(
        record=head.model_copy(update={"modules": tuple(modules)}),
        modules=tuple(comparisons),
        resolved=tuple(resolved),
        regressions=regressions,
    )
