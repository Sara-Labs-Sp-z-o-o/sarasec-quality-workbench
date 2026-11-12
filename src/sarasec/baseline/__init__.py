"""Baseline comparison: classify head findings against a base run, track resolved debt."""

from sarasec.baseline.diff import Comparison, ModuleComparison, ResolvedFinding, classify
from sarasec.baseline.renames import MAX_RENAME_BYTES, parse_renames

__all__ = [
    "MAX_RENAME_BYTES",
    "Comparison",
    "ModuleComparison",
    "ResolvedFinding",
    "classify",
    "parse_renames",
]
