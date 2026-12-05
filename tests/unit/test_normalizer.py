from __future__ import annotations

from sarasec.findings.models import (
    Confidence,
    Finding,
    RawFinding,
    Severity,
    Span,
    VerificationStatus,
)
from sarasec.findings.normalizer import (
    UNSAFE_PATH,
    fingerprint,
    normalize_findings,
    normalize_path,
)


def raw(**kw: object) -> RawFinding:
    base: dict[str, object] = {
        "rule_id": "E501",
        "category": "lint",
        "severity": Severity.LOW,
        "confidence": Confidence.HIGH,
        "path": "src/a.py",
        "message": "line too long",
        "span": Span(line_start=10),
        "context": "x = 1",
    }
    base.update(kw)
    return RawFinding(**base)


def norm(items: list[RawFinding], advisory: bool = False) -> list[Finding]:
    return normalize_findings(
        items, engine="ruff", engine_version="1.0", seen_at="T", advisory=advisory
    )


def test_fingerprint_ignores_line_numbers() -> None:
    a = norm([raw(span=Span(line_start=10))])[0]
    b = norm([raw(span=Span(line_start=99))])[0]
    assert a.fingerprint == b.fingerprint and a.finding_id == b.finding_id


def test_fingerprint_changes_with_rule_path_symbol_context() -> None:
    base = fingerprint("r", "p", "s", "c", "m")
    assert base != fingerprint("r2", "p", "s", "c", "m")
    assert base != fingerprint("r", "p2", "s", "c", "m")
    assert base != fingerprint("r", "p", "s2", "c", "m")
    assert base != fingerprint("r", "p", "s", "c2", "m")
    assert base != fingerprint("r", "p", "s", "c", "m", "other-engine")
    assert fingerprint("r", "p", "s", "a   b", "m") == fingerprint("r", "p", "s", "a b", "m")


def test_duplicates_merge_but_keep_provenance() -> None:
    items = [
        raw(span=Span(line_start=3), source_diagnostic_id="d1"),
        raw(span=Span(line_start=9), severity=Severity.HIGH, source_diagnostic_id="d2"),
    ]
    out = norm(items)
    assert len(out) == 1
    assert out[0].severity is Severity.HIGH
    assert [p["source_diagnostic_id"] for p in out[0].provenance] == ["d1", "d2"]


def test_output_order_is_deterministic() -> None:
    items = [raw(path="b.py", context="1"), raw(path="a.py", context="2"), raw(rule_id="A1")]
    assert [f.fingerprint for f in norm(items)] == [f.fingerprint for f in norm(items[::-1])]


def test_hostile_paths_are_neutralized() -> None:
    for bad in ["../../etc/passwd", "/etc/passwd", "C:\\Windows\\x", "~/x", "a\x00b", ""]:
        f = norm([raw(path=bad)])[0]
        assert f.path == UNSAFE_PATH
        assert f.verification_status is VerificationStatus.REVIEW_REQUIRED
        assert f.confidence is Confidence.LOW


def test_path_normalization() -> None:
    assert normalize_path("./a\\b//c.py") == "a/b/c.py"
    assert normalize_path("a/../b") is None


def test_secrets_never_survive_normalization() -> None:
    secret = "ghp_" + "z" * 36
    f = norm([raw(message=f"token {secret}", evidence=f"x = '{secret}'", context=secret)])[0]
    dumped = f.model_dump_json()
    assert secret not in dumped


def test_advisory_cannot_be_verified() -> None:
    f = norm([raw(verification_status=VerificationStatus.VERIFIED)], advisory=True)[0]
    assert f.verification_status is VerificationStatus.UNVERIFIED
    g = norm([raw(verification_status=VerificationStatus.VERIFIED)])[0]
    assert g.verification_status is VerificationStatus.VERIFIED


def test_normalized_provenance_records_unmodified_paths() -> None:
    canonical = norm([raw(path="src/a.py")])[0]
    transformed = norm([raw(path="src/\x1b[31ma.py")])[0]
    assert canonical.path == transformed.path == "src/a.py"
    assert canonical.provenance[0]["path_preserved"] is True
    assert transformed.provenance[0]["path_preserved"] is False
