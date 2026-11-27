"""Source-free advice through the Gemini Developer API."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from sarasec.advisory.cloud import CloudEndpoint
from sarasec.advisory.contract import GEMINI_MODEL, AdviceError

ENDPOINT = CloudEndpoint(
    "generativelanguage.googleapis.com",
    f"/v1beta/models/{GEMINI_MODEL}:generateContent",
    "Gemini",
    "SARASEC_GOOGLE_API_KEY",
    token_header="x-goog-api-key",
    token_prefix="",
    token_pattern=r"(?:AQ\.)?[A-Za-z0-9_-]{16,512}",
)


def request(
    config: dict[str, Any], messages: list[dict[str, str]], schema: dict[str, Any]
) -> dict[str, Any]:
    supported = deepcopy(schema)
    advice = supported["properties"]["suggestions"]["items"]["properties"]["advice"]
    advice.pop("minLength")
    advice.pop("maxLength")
    return {
        "systemInstruction": {"parts": [{"text": messages[0]["content"]}]},
        "contents": [{"role": "user", "parts": [{"text": messages[1]["content"]}]}],
        "generationConfig": {
            "candidateCount": 1,
            "maxOutputTokens": config["max_output_tokens"],
            "responseMimeType": "application/json",
            "responseJsonSchema": supported,
            "thinkingConfig": {"thinkingLevel": "MINIMAL", "includeThoughts": False},
        },
    }


def fetch(
    config: dict[str, Any], body: dict[str, Any], confirmation: str | None
) -> tuple[str, dict[str, int]]:
    response = ENDPOINT.send(config, body, confirmation)
    if response.get("modelVersion") != config["model"]:
        raise AdviceError("Gemini returned a different model")
    content = _answer(response.get("candidates"))
    usage = response.get("usageMetadata")
    if not isinstance(usage, dict):
        raise AdviceError("Gemini returned invalid token usage")
    prompt = usage.get("promptTokenCount")
    answer = usage.get("candidatesTokenCount")
    thoughts = usage.get("thoughtsTokenCount", 0)
    total = usage.get("totalTokenCount")
    tool_prompt = usage.get("toolUsePromptTokenCount", 0)
    if (
        type(prompt) is not int
        or type(answer) is not int
        or type(thoughts) is not int
        or type(total) is not int
        or type(tool_prompt) is not int
        or prompt <= 0
        or answer <= 0
        or thoughts < 0
        or tool_prompt != 0
        or total != prompt + answer + thoughts
    ):
        raise AdviceError("Gemini returned invalid token usage")
    return content, {"input_tokens": prompt, "output_tokens": answer + thoughts}


def _answer(candidates: object) -> str:
    if not isinstance(candidates, list) or len(candidates) != 1:
        raise AdviceError("Gemini response must contain one candidate")
    candidate = candidates[0]
    if (
        not isinstance(candidate, dict)
        or candidate.get("finishReason") != "STOP"
        or candidate.get("groundingMetadata")
        or candidate.get("citationMetadata")
    ):
        raise AdviceError("Gemini returned an incomplete or unsupported candidate")
    content = candidate.get("content")
    if not isinstance(content, dict) or content.get("role") != "model":
        raise AdviceError("Gemini returned unsupported model content")
    parts = content.get("parts")
    if not isinstance(parts, list) or not parts:
        raise AdviceError("Gemini returned no advice text")
    text = []
    for part in parts:
        if (
            not isinstance(part, dict)
            or set(part) - {"text", "thought", "thoughtSignature"}
            or part.get("thought", False) is not False
            or not isinstance(part.get("text"), str)
        ):
            raise AdviceError("Gemini returned thought text, a tool call or unsupported output")
        text.append(part["text"])
    combined = "".join(text)
    if len(combined) > 32768:
        raise AdviceError("Gemini returned oversized advice text")
    return combined
