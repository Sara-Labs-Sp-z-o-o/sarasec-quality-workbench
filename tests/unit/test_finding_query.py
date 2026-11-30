from __future__ import annotations

from policy_support import finding

from sarasec.findings.models import BaselineRelation, Confidence, Severity, VerificationStatus
from sarasec.findings.query import FindingQuery


def test_exact_filters_combine_with_case_insensitive_text() -> None:
    query = FindingQuery.parse(
        "SEVERITY:HIGH confidence:medium module:quality.ruff baseline:new "
        "verification:verified status:open  SRC/ "
    )
    item = finding(
        severity=Severity.HIGH, confidence=Confidence.MEDIUM, relation=BaselineRelation.NEW
    )
    assert query.matches("quality.ruff", item, str)
    assert not query.matches("quality.mypy", item, str)
    unverified = item.model_copy(update={"verification_status": VerificationStatus.UNVERIFIED})
    assert not query.matches("quality.ruff", unverified, str)
    assert not query.matches("quality.ruff", item.model_copy(update={"status": "closed"}), str)


def test_search_keeps_unrecognized_or_nonleading_fields_literal() -> None:
    item = finding(message="request host:8080   severity:high")
    assert FindingQuery.parse("host:8080   severity:high").matches("quality.ruff", item, str)
    assert not FindingQuery.parse("host:8080 severity:high").matches("quality.ruff", item, str)
    assert FindingQuery.parse("   ").matches("quality.ruff", item, str)
