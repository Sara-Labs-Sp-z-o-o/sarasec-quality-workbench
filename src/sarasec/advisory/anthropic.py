"""Source-free advice through the Anthropic Messages API."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from sarasec.advisory.cloud import CloudEndpoint
from sarasec.advisory.contract import AdviceError

ENDPOINT = CloudEndpoint(
    "api.anthropic.com",
    "/v1/messages",
    "Anthropic",
    "SARASEC_ANTHROPIC_API_KEY",
    token_header="x-api-key",
    token_prefix="",
    version_header=("anthropic-version", "2023-06-01"),
)


def request(
    config: dict[str, Any], messages: list[dict[str, str]], schema: dict[str, Any]
) -> dict[str, Any]:
    # The provider rejects these schema keywords. The receipt validator still enforces them.
    supported = deepcopy(schema)
    suggestions = supported["properties"]["suggestions"]
    suggestions.pop("maxItems")
    advice = suggestions["items"]["properties"]["advice"]
    advice.pop("minLength")
    advice.pop("maxLength")
    return {
        "model": config["model"],
        "max_tokens": config["max_output_tokens"],
        "system": messages[0]["content"],
        "messages": messages[1:],
        "output_config": {"format": {"type": "json_schema", "schema": supported}},
        "service_tier": "standard_only",
        "stream": False,
    }


def fetch(
    config: dict[str, Any], body: dict[str, Any], confirmation: str | None
) -> tuple[str, dict[str, int]]:
    response = ENDPOINT.send(config, body, confirmation)
    if (
        response.get("type") != "message"
        or response.get("role") != "assistant"
        or response.get("model") != config["model"]
        or response.get("stop_reason") != "end_turn"
    ):
        raise AdviceError("Anthropic returned a refusal, partial response or different model")
    parts = response.get("content")
    if (
        not isinstance(parts, list)
        or len(parts) != 1
        or not isinstance(parts[0], dict)
        or parts[0].get("type") != "text"
        or parts[0].get("citations")
    ):
        raise AdviceError("Anthropic returned unsupported output")
    content = parts[0].get("text")
    if not isinstance(content, str) or len(content) > 32768:
        raise AdviceError("Anthropic returned invalid or oversized advice text")
    usage = response.get("usage")
    if (
        not isinstance(usage, dict)
        or any(type(usage.get(key)) is not int for key in ("input_tokens", "output_tokens"))
        or any(
            usage.get(key) not in (None, 0)
            for key in ("cache_creation_input_tokens", "cache_read_input_tokens")
        )
        or usage.get("service_tier") not in (None, "standard")
    ):
        raise AdviceError("Anthropic returned unsupported token usage")
    return content, {key: usage[key] for key in ("input_tokens", "output_tokens")}
