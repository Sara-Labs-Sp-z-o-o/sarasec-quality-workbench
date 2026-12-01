"""Normalize adapter output into stable, deduplicated, redacted findings."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

from sarasec.config.loader import canonical_json
from sarasec.findings.models import (
    Confidence,
    Finding,
    RawFinding,
    Severity,
    VerificationStatus,
)
from sarasec.findings.redaction import redact

UNSAFE_PATH = "<unsafe-path>"
_WS = re.compile(r"\s+")


def normalize_path(path: str) -> str | None:
    """Return a clean repository-relative POSIX path, or None if it is unsafe."""
    if not path or "\x00" in path:
        return None
    candidate = path.replace("\\", "/")
    if candidate.startswith("/") or PureWindowsPath(path).drive or candidate.startswith("~"):
        return None
    parts = [p for p in PurePosixPath(candidate).parts if p not in (".", "")]
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def _sanitize_path(path: str) -> str:
    return redact(path, max_len=512)


def fingerprint(
    rule_id: str, path: str, symbol: str | None, context: str, message: str, engine: str = ""
) -> str:
    """Stable identity from engine, rule, path, symbol and context. Line numbers are excluded.

    The engine is part of the identity: two tools sharing a rule id (e.g. 'E501') at the
    same place are distinct findings, not one.
    """
    basis = _WS.sub(" ", context).strip() or _WS.sub(" ", message).strip()
    payload = canonical_json(
        {"engine": engine, "rule": rule_id, "path": path, "symbol": symbol or "", "ctx": basis}
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def normalize_findings(
    raw: Iterable[RawFinding],
    *,
    engine: str,
    engine_version: str | None,
    seen_at: str,
    advisory: bool = False,
) -> list[Finding]:
    merged: dict[str, dict[str, Any]] = {}
    for item in raw:
        clean_path = normalize_path(item.path)
        unsafe = clean_path is None
        path = UNSAFE_PATH if clean_path is None else _sanitize_path(clean_path)
        context = redact(item.context or "", max_len=None)
        fp = fingerprint(item.rule_id, path, item.symbol, context, item.message, engine)
        confidence = Confidence.LOW if unsafe else item.confidence
        verification = item.verification_status
        if unsafe:
            verification = VerificationStatus.REVIEW_REQUIRED
        if advisory and verification is VerificationStatus.VERIFIED:
            verification = VerificationStatus.UNVERIFIED
        prov = {
            "engine": engine,
            "source_diagnostic_id": (
                redact(item.source_diagnostic_id, 128) if item.source_diagnostic_id else None
            ),
            "line": item.span.line_start if item.span else None,
            "path_preserved": clean_path is not None and item.path == clean_path == path,
        }
        existing = merged.get(fp)
        if existing is None:
            merged[fp] = {
                "item": item,
                "path": path,
                "confidence": confidence,
                "verification": verification,
                "prov": [prov],
            }
            continue
        existing["prov"].append(prov)
        if item.severity.rank > existing["item"].severity.rank:
            existing["item"] = item
        if confidence.rank > existing["confidence"].rank:
            existing["confidence"] = confidence

    findings: list[Finding] = []
    for fp, entry in merged.items():
        best: RawFinding = entry["item"]
        excerpt = redact(best.evidence, 240) if best.evidence else None
        findings.append(
            Finding(
                finding_id=f"F-{fp[:16]}",
                fingerprint=fp,
                category=redact(best.category, 64),
                rule_id=redact(best.rule_id, 128),
                engine=engine,
                engine_version=redact(engine_version, 64) if engine_version else None,
                severity=best.severity,
                confidence=entry["confidence"],
                path=entry["path"],
                span=best.span,
                symbol=redact(best.symbol, 256) if best.symbol else None,
                message=redact(best.message, 400),
                evidence_ref=(
                    "sha256:" + hashlib.sha256(excerpt.encode("utf-8")).hexdigest()[:16]
                    if excerpt
                    else None
                ),
                evidence_excerpt=excerpt,
                remediation_guidance=(
                    redact(best.remediation_guidance, 400) if best.remediation_guidance else None
                ),
                first_seen=seen_at,
                last_seen=seen_at,
                verification_status=entry["verification"],
                provenance=tuple(
                    sorted(
                        entry["prov"],
                        key=lambda p: (p["line"] or 0, str(p["source_diagnostic_id"])),
                    )
                ),
            )
        )
    findings.sort(
        key=lambda f: (f.path, f.span.line_start if f.span else 0, f.rule_id, f.fingerprint)
    )
    return findings


__all__ = ["Severity", "fingerprint", "normalize_findings", "normalize_path"]
