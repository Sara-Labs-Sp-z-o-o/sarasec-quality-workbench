from __future__ import annotations

from policy_support import finding

from sarasec.findings.models import BaselineRelation, Confidence, Severity, VerificationStatus
from sarasec.findings.query import FindingQuery


def test_exact_filters_combine_with_case_insensitive_text() -> None:
    query = FindingQuery.parse(
        "SEVERITY:HIGH confidence:medium module:quality.ruff baseline:new "
        "verification:verified  SRC/ "
    )
    item = finding(
        severity=Severity.HIGH, confidence=Confidence.MEDIUM, relation=BaselineRelation.NEW
    )
    assert query.matches("quality.ruff", item, str)
    assert not query.matches("quality.mypy", item, str)
    unverified = item.model_copy(update={"verification_status": VerificationStatus.UNVERIFIED})
    assert not query.matches("quality.ruff", unverified, str)


def test_search_keeps_unrecognized_or_nonleading_fields_literal() -> None:
    item = finding(message="request host:8080   severity:high")
    assert FindingQuery.parse("host:8080   severity:high").matches("quality.ruff", item, str)
    assert not FindingQuery.parse("host:8080 severity:high").matches("quality.ruff", item, str)
    assert FindingQuery.parse("   ").matches("quality.ruff", item, str)


def test_dash_delimiter_makes_filter_like_text_literal() -> None:
    item = finding(message="module:foo status:401")
    assert FindingQuery.parse("-- module:foo").matches("quality.ruff", item, str)
    assert FindingQuery.parse("status:401").matches("quality.ruff", item, str)
    assert FindingQuery.parse("module:quality.ruff -- module:foo").matches(
        "quality.ruff", item, str
    )
    assert not FindingQuery.parse("module:foo").matches("quality.ruff", item, str)


def test_rule_engine_category_and_quoted_path_filters() -> None:
    item = finding(path='src/with spaces/"entry".py').model_copy(
        update={"category": "security", "rule_id": "RULE-001", "engine": "checker"}
    )
    query = FindingQuery.parse(
        r'category:Security rule:RULE-001 path:"src/with spaces/\"entry\".py"'
    )
    assert query.matches("security.sast", item, str)
    assert not query.matches("security.sast", item.model_copy(update={"path": "other.py"}), str)
    assert FindingQuery.parse("security.sast RULE-001").matches("security.sast", item, str)
    assert FindingQuery.parse("engine:checker src/").matches("security.sast", item, str)
    assert not FindingQuery.parse("rule:RULE-002").matches("security.sast", item, str)


def test_invalid_quoted_filter_is_literal_search_text() -> None:
    raw = 'path:"missing closing quote'
    item = finding(message=raw)
    parsed = FindingQuery.parse(raw)
    assert not parsed.filters and parsed.text == raw
    assert parsed.matches("quality.ruff", item, str)
