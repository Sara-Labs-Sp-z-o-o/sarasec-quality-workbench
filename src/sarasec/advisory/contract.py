"""Standard-library-only advice contract; copied into the self-contained security bundle."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

HEX = re.compile(r"[0-9a-f]{64}\Z")
MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:-]{0,127}\Z")
ADVICE_MAX = 320
LOCAL_PROVIDER = "ollama_local"
OPENAI_PROVIDER = "openai"
OPENAI_MODEL = "gpt-6-luna"
ANTHROPIC_PROVIDER = "anthropic"
ANTHROPIC_MODEL = "claude-haiku-4-5-20251001"
GEMINI_PROVIDER = "gemini"
GEMINI_MODEL = "gemini-3.1-flash-lite"
CLOUD_MODELS = {
    OPENAI_PROVIDER: OPENAI_MODEL,
    ANTHROPIC_PROVIDER: ANTHROPIC_MODEL,
    GEMINI_PROVIDER: GEMINI_MODEL,
}
FIELDS = {
    "schema_version",
    "kind",
    "target_id",
    "repository",
    "provider",
    "model",
    "model_digest",
    "source_sha256",
    "source_run",
    "source_report_digest",
    "created_at",
    "scope",
    "usage",
    "suggestions",
    "limits",
}
LIMITS = ("max_findings", "max_input_tokens", "max_output_tokens", "max_total_tokens", "timeout_s")
DIFF_FIELDS = {"diff_context_sha256", "diff_policy_sha256"}


class AdviceError(Exception):
    """Fixed diagnostics only; rejected model/report text must not enter error messages."""


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def text(value: Any, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > maximum
        or not value.isprintable()
    ):
        raise AdviceError("advice metadata contains invalid text")
    return value


def path(value: Any, *, artifact: bool = True) -> str:
    relative = text(value, 512)
    if (
        relative.startswith(("/", "~"))
        or "\\" in relative
        or PureWindowsPath(relative).drive
        or ".." in PurePosixPath(relative).parts
        or (artifact and any(c in relative for c in "*?["))
        or str(PurePosixPath(relative)) != relative
    ):
        raise AdviceError("advice source path is not repository-relative")
    return relative


def policy(config: dict[str, Any]) -> None:
    provider = config.get("provider", LOCAL_PROVIDER)
    if provider == LOCAL_PROVIDER:
        if (
            MODEL.fullmatch(config["model"]) is None
            or ":cloud" in config["model"].lower()
            or HEX.fullmatch(config["model_digest"]) is None
        ):
            raise AdviceError("configure an explicit local model name and full model digest")
    elif provider in CLOUD_MODELS:
        if config["model"] != CLOUD_MODELS[provider] or config["model_digest"]:
            raise AdviceError(f"select model {CLOUD_MODELS[provider]} and omit model_digest")
        if estimated_cost(config) > config.get("max_cost_micro_usd", 0):
            raise AdviceError("the estimated cloud reservation exceeds max_cost_micro_usd")
    else:
        raise AdviceError("unsupported advice provider")
    if not config["allowed_modules"]:
        raise AdviceError("select allowed_modules for advisory review")
    if config["max_input_tokens"] + config["max_output_tokens"] > config["max_total_tokens"]:
        raise AdviceError("input/output reservations exceed max_total_tokens")
    path(config["source_report"])
    path(config["receipt"])
    if config["source_report"] == config["receipt"]:
        raise AdviceError("source_report and receipt must be different files")


def estimated_cost(config: dict[str, Any]) -> int:
    """Estimated microdollars at standard pricing, rounded up."""
    input_rate, output_rate = {
        OPENAI_PROVIDER: (125, 500),  # Include the OpenAI cache-write premium.
        ANTHROPIC_PROVIDER: (1000, 5000),
        GEMINI_PROVIDER: (250, 1500),
    }[config["provider"]]
    input_tokens: int = config["max_input_tokens"]
    output_tokens: int = config["max_output_tokens"]
    return (input_rate * input_tokens + output_rate * output_tokens + 999) // 1000


def limits(config: dict[str, Any]) -> dict[str, Any]:
    values = {key: config[key] for key in LIMITS}
    if config.get("provider") in CLOUD_MODELS:
        values["max_cost_micro_usd"] = config["max_cost_micro_usd"]
    return values


def diff_policy(config: dict[str, Any]) -> None:
    if not config.get("allow_diff_context"):
        raise AdviceError("this project has not enabled diff context")
    if config.get("provider") in CLOUD_MODELS and not config.get("allow_cloud_diff_context"):
        raise AdviceError("this project has not approved diff context for cloud advice")
    if not config.get("diff_context") or not config.get("diff_paths"):
        raise AdviceError("select a review patch and the exact diff_paths allowed for review")
    patch = path(config["diff_context"])
    if patch in (config["source_report"], config["receipt"]):
        raise AdviceError("diff_context must be separate from the report and receipt")


def diff_policy_digest(config: dict[str, Any]) -> str:
    return digest(
        canonical(
            {
                "artifact": config["diff_context"],
                "paths": sorted(config["diff_paths"]),
            }
        ).encode()
    )


def scope(source: Any, config: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(source, dict) or not isinstance(source.get("modules"), list):
        raise AdviceError("source is not a run report")
    for key, bound in (
        ("target_id", 64),
        ("repository", 129),
        ("run_id", 128),
        ("report_digest", 64),
    ):
        text(source.get(key), bound)
    if HEX.fullmatch(source["report_digest"]) is None:
        raise AdviceError("invalid source report digest")
    if any(source[key] != config[key] for key in ("target_id", "repository")):
        raise AdviceError("source report belongs to a different target")
    selected = []
    seen: set[tuple[str, str]] = set()
    for module in source["modules"]:
        if not isinstance(module, dict):
            raise AdviceError("invalid source module")
        if module.get("key") not in config["allowed_modules"]:
            continue
        if module.get("mode") not in ("audit", "gate") or module.get("status") not in (
            "passed",
            "findings",
        ):
            raise AdviceError("selected source modules must have complete deterministic findings")
        findings = module.get("findings", [])
        if not isinstance(findings, list):
            raise AdviceError("invalid source findings")
        if bool(findings) != (module["status"] == "findings"):
            raise AdviceError("source module status is inconsistent with its findings")
        for finding in findings:
            if not isinstance(finding, dict):
                raise AdviceError("invalid source finding")
            fp = text(finding.get("fingerprint"), 64)
            if HEX.fullmatch(fp) is None or (module["key"], fp) in seen:
                raise AdviceError("invalid or duplicate source fingerprint")
            seen.add((module["key"], fp))
            span = finding.get("span")
            if span is not None:
                if isinstance(span, dict) and set(span) <= {"line_start", "line_end"}:
                    span = {"line_start": span.get("line_start"), "line_end": span.get("line_end")}
                if (
                    not isinstance(span, dict)
                    or set(span) != {"line_start", "line_end"}
                    or type(span["line_start"]) is not int
                    or not 1 <= span["line_start"] <= 2**31
                    or (
                        span["line_end"] is not None
                        and (
                            type(span["line_end"]) is not int
                            or not span["line_start"] <= span["line_end"] <= 2**31
                        )
                    )
                ):
                    raise AdviceError("invalid source range")
            if finding.get("severity") not in ("info", "low", "medium", "high", "critical"):
                raise AdviceError("invalid source severity")
            selected.append(
                {
                    "module": text(module["key"], 128),
                    "fingerprint": fp,
                    "path": path(finding.get("path"), artifact=False),
                    "span": span,
                    "rule_id": text(finding.get("rule_id"), 128),
                    "severity": finding["severity"],
                }
            )
    if not selected or len(selected) > config["max_findings"]:
        raise AdviceError(
            "source finding count is empty or exceeds max_findings; narrow allowed_modules"
        )
    selected.sort(key=lambda row: (row["module"], row["fingerprint"]))
    return [{"ref": f"r{i}", **row} for i, row in enumerate(selected)]


def suggestions(value: Any, selected: list[dict[str, Any]]) -> list[dict[str, str]]:
    if not isinstance(value, dict) or set(value) != {"suggestions"}:
        raise AdviceError("model output must contain only suggestions")
    rows = value["suggestions"]
    if not isinstance(rows, list) or len(rows) > len(selected):
        raise AdviceError("invalid suggestion count")
    allowed = {row["ref"] for row in selected}
    seen: set[str] = set()
    output = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"ref", "advice"}:
            raise AdviceError("suggestions must contain only a reference and advice text")
        ref = text(row["ref"], 8)
        if ref not in allowed or ref in seen:
            raise AdviceError("model output references an unknown or duplicate source")
        seen.add(ref)
        output.append({"ref": ref, "advice": text(row["advice"], ADVICE_MAX)})
    return output


def validate_receipt(
    receipt: Any,
    source: Any,
    source_sha256: str,
    config: dict[str, Any],
    *,
    now: datetime | None = None,
) -> list[dict[str, str]]:
    policy(config)
    selected = scope(source, config)
    if not isinstance(receipt, dict) or set(receipt) not in (FIELDS, FIELDS | DIFF_FIELDS):
        raise AdviceError("invalid advice receipt fields")
    if "diff_context_sha256" in receipt:
        diff_policy(config)
        if receipt["diff_policy_sha256"] != diff_policy_digest(config):
            raise AdviceError("diff context no longer matches the configured patch scope")
        digest_value = receipt["diff_context_sha256"]
        if not isinstance(digest_value, str) or HEX.fullmatch(digest_value) is None:
            raise AdviceError("invalid diff context digest")
    if type(receipt["schema_version"]) is not int or receipt["schema_version"] != 1:
        raise AdviceError("unsupported advice receipt version")
    provider = config.get("provider", LOCAL_PROVIDER)
    if receipt["kind"] != "model_suggestion" or receipt["provider"] != provider:
        raise AdviceError("unsupported advice receipt kind or provider")
    for key in ("target_id", "repository"):
        if receipt[key] != source.get(key):
            raise AdviceError("advice receipt belongs to a different target")
    expected_digest = config["model_digest"] if provider == LOCAL_PROVIDER else None
    if receipt["model"] != config["model"] or receipt["model_digest"] != expected_digest:
        raise AdviceError("advice receipt does not match the selected model")
    if (
        receipt["source_sha256"] != source_sha256
        or receipt["source_run"] != source.get("run_id")
        or receipt["source_report_digest"] != source.get("report_digest")
    ):
        raise AdviceError("advice receipt does not match the source report")
    if canonical(receipt["scope"]) != canonical(selected) or canonical(
        receipt["limits"]
    ) != canonical(limits(config)):
        raise AdviceError("advice receipt does not match the configured scope or limits")
    try:
        created = datetime.fromisoformat(text(receipt["created_at"], 40).replace("Z", "+00:00"))
        if created.tzinfo is None:
            raise ValueError
        clock = now or datetime.now(UTC)
        if created > clock + timedelta(minutes=5) or clock - created > timedelta(
            hours=config["max_age_hours"]
        ):
            raise ValueError
    except (ValueError, OverflowError):
        raise AdviceError("advice receipt is stale or has an invalid timestamp") from None
    usage = receipt["usage"]
    if not isinstance(usage, dict) or set(usage) != {"input_tokens", "output_tokens"}:
        raise AdviceError("invalid advice usage metadata")
    for key in ("input_tokens", "output_tokens"):
        if type(usage[key]) is not int or not 1 <= usage[key] <= config["max_" + key]:
            raise AdviceError("advice usage exceeds the configured reservation")
    if sum(usage.values()) > config["max_total_tokens"]:
        raise AdviceError("advice usage exceeds max_total_tokens")
    return suggestions({"suggestions": receipt["suggestions"]}, selected)
