"""Offline ingestion of explicitly retained, unverified model advice."""

from __future__ import annotations

import sys
from typing import Any

import _advice
import _bundle
from _bundle import CheckError, Result


def run(config: dict[str, Any]) -> Result:
    if not config["retain_advice"]:
        return Result(
            detail="advice retention is off; review the receipt before enabling retain_advice"
        )
    if not config["source_report"] or not config["receipt"]:
        return Result(detail="not configured: set source_report and receipt")
    try:
        _advice.policy(config)
        artifacts = _bundle.find_artifacts([config["source_report"], config["receipt"]])
        if artifacts.missing or len(artifacts.found) != 2:
            return Result(detail="source report or advice receipt is missing")
        by_path = {a.path: a for a in artifacts.found}
        source_file = by_path[config["source_report"]]
        receipt_file = by_path[config["receipt"]]
        source, receipt = _bundle.parse_json(source_file), _bundle.parse_json(receipt_file)
        advice = _advice.validate_receipt(receipt, source, source_file.digest, config)
        selected = {row["ref"]: row for row in _advice.scope(source, config)}
    except _advice.AdviceError as exc:
        raise CheckError(str(exc)) from None
    findings = []
    provider = config.get("provider", _advice.LOCAL_PROVIDER)
    model_identity = config["model_digest"] or f"{provider}:{config['model']}"
    for item in advice:
        anchor = selected[item["ref"]]
        span = anchor["span"]
        found = _bundle.finding(
            "assist.llm_review",
            "info",
            anchor["path"],
            "Unverified model suggestion: " + item["advice"],
            line=span["line_start"] if span else None,
            end_line=span["line_end"] if span else None,
            category="model_suggestion",
            confidence="low",
            context=f"{model_identity}:{anchor['module']}:{anchor['fingerprint']}",
            diagnostic=anchor["fingerprint"],
            guidance=(
                f"{provider} model {config['model']}. Human review required. "
                "Advice cannot waive findings or authorize a fix."
            ),
        )
        found["evidence"] = (
            f"model_suggestion; source run {source['run_id']}; fingerprint {anchor['fingerprint']}"
        )
        findings.append(found)
    versions = {"advice-receipt": artifacts.fingerprint(), "advice-model": model_identity}
    inputs = "Diagnostic metadata"
    if "diff_context_sha256" in receipt:
        versions["advice-diff"] = receipt["diff_context_sha256"]
        inputs = "Metadata + redacted patch lines"
    detail = f"{inputs}. {provider}/{config['model']}."
    if provider in _advice.CLOUD_MODELS:
        cost_usd = _advice.estimated_cost(config) / 1_000_000
        detail += f" Estimated maximum cost: ${cost_usd:.6f} USD."
    if not findings:
        detail = f"No advice supplied. {detail}"
    return Result(
        findings=findings,
        analyzed=len(selected),
        unit="advisory inputs",
        detail=detail,
        versions=versions,
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
