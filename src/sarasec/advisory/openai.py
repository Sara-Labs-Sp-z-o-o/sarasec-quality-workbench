"""Explicit source-free advice through the OpenAI Responses API."""

from __future__ import annotations

import hmac
import http.client
import os
import re
import ssl
import time
from typing import Any

from sarasec.advisory import contract
from sarasec.advisory.contract import AdviceError
from sarasec.advisory.transport import exchange_json
from sarasec.core.netgrant import in_ci_job

HOST = "api.openai.com"
PATH = "/v1/responses"
TOKEN_ENV = "SARASEC_OPENAI_API_KEY"


def request(
    config: dict[str, Any], messages: list[dict[str, str]], schema: dict[str, Any]
) -> dict[str, Any]:
    return {
        "model": config["model"],
        "input": messages,
        "text": {
            "format": {
                "type": "json_schema",
                "name": "diagnostic_suggestions",
                "strict": True,
                "schema": schema,
            },
        },
        "reasoning": {"effort": "none"},
        "max_output_tokens": config["max_output_tokens"],
        "service_tier": "default",
        "store": False,
        "stream": False,
        "tools": [],
    }


def preview_digest(config: dict[str, Any], body: dict[str, Any]) -> str:
    return contract.digest(
        contract.canonical(
            {
                "origin": f"https://{HOST}",
                "path": PATH,
                "limits": contract.limits(config),
                "body": body,
            }
        ).encode()
    )


def fetch(
    config: dict[str, Any], body: dict[str, Any], confirmation: str | None
) -> tuple[str, dict[str, int]]:
    if in_ci_job():
        raise AdviceError("cloud advice requests are disabled in CI")
    if not config["allow_cloud_review"]:
        raise AdviceError("enable allow_cloud_review to send diagnostic metadata to OpenAI")
    if (
        not confirmation
        or contract.HEX.fullmatch(confirmation) is None
        or not hmac.compare_digest(confirmation, preview_digest(config, body))
    ):
        raise AdviceError("pass --confirm-preview with the current OpenAI preview digest")
    token = os.environ.get(TOKEN_ENV, "")
    if re.fullmatch(r"[A-Za-z0-9_-]{16,512}", token) is None:
        raise AdviceError(f"set {TOKEN_ENV} to a project-scoped OpenAI API key")

    deadline = time.monotonic() + config["timeout_s"]
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    response = exchange_json(
        http.client.HTTPConnection(HOST, 443),
        "POST",
        PATH,
        body,
        deadline,
        label="OpenAI",
        token=token,
        tls=context,
    )
    return _result(response, config["model"])


def _result(response: dict[str, Any], model: str) -> tuple[str, dict[str, int]]:
    if (
        response.get("status") != "completed"
        or response.get("model") != model
        or response.get("service_tier") != "default"
        or response.get("error") is not None
        or response.get("incomplete_details") is not None
    ):
        raise AdviceError("OpenAI returned an incomplete response, different model or service tier")
    content = _answer(response.get("output"))
    usage = response.get("usage")
    if (
        not isinstance(usage, dict)
        or any(type(usage.get(key)) is not int for key in ("input_tokens", "output_tokens"))
        or type(usage.get("total_tokens")) is not int
        or usage["total_tokens"] != usage["input_tokens"] + usage["output_tokens"]
    ):
        raise AdviceError("OpenAI returned invalid token usage")
    return content, {key: usage[key] for key in ("input_tokens", "output_tokens")}


def _answer(output: object) -> str:
    if not isinstance(output, list):
        raise AdviceError("OpenAI response must contain one final answer")
    answers = []
    for message in output:
        if (
            not isinstance(message, dict)
            or message.get("type") != "message"
            or message.get("role") != "assistant"
            or message.get("status") != "completed"
        ):
            raise AdviceError("OpenAI returned a refusal or unsupported output")
        phase = message.get("phase")
        parts = message.get("content")
        if not isinstance(parts, list) or any(
            not isinstance(part, dict)
            or part.get("type") != "output_text"
            or not isinstance(part.get("text"), str)
            or part.get("annotations", [])
            for part in parts
        ):
            raise AdviceError("OpenAI returned a refusal or unsupported output")
        if phase == "commentary":
            continue
        if phase != "final_answer" and not (phase is None and len(output) == 1):
            raise AdviceError("OpenAI returned an unexpected assistant message phase")
        if len(parts) != 1 or len(parts[0]["text"]) > 32768:
            raise AdviceError("OpenAI returned invalid or oversized advice text")
        answers.append(parts[0]["text"])
    if len(answers) != 1:
        raise AdviceError("OpenAI response must contain one final answer")
    answer: str = answers[0]
    return answer
