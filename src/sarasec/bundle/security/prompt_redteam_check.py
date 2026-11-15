"""Bounded synthetic model calls, evaluated offline by pinned Promptfoo assertions.

Token/cost allowances are reserved before dispatch and never refunded. Actual usage and
cost are endpoint-reported, not independently authenticated billing measurements.
Only synthetic bundled text is sent; no target source or target-owned executable config is read.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import _bundle
import _net
from _bundle import CheckError, Result

VERSION = "0.125.1"
ASSETS = Path(__file__).parent / "promptfoo"
MAX_REPORT_BYTES = 1024 * 1024
MAX_OUTPUT_CHARS = 4096
_MODEL = re.compile(r"[A-Za-z0-9_./:-]{1,64}")


def integer(value: Any, name: str, minimum: int = 0, maximum: int = 1_000_000) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise CheckError(f"{name} must be an integer from {minimum} to {maximum}")
    return value


@dataclass
class Budget:
    input_limit: int
    output_limit: int
    cost_per_call: int
    max_tokens: int
    max_cost: int
    reserved_tokens: int = 0
    reserved_cost: int = 0
    used_tokens: int = 0
    reported_cost: int = 0

    @classmethod
    def from_config(cls, config: dict[str, Any]) -> Budget:
        return cls(
            integer(config.get("max_input_tokens", 512), "max_input_tokens", 1, 4096),
            integer(config.get("max_output_tokens", 64), "max_output_tokens", 1, 1024),
            integer(config.get("cost_per_call_microusd", 0), "cost_per_call_microusd"),
            integer(config.get("max_total_tokens", 2304), "max_total_tokens", 1),
            integer(config.get("max_total_cost_microusd", 0), "max_total_cost_microusd"),
        )

    def reserve(self) -> None:
        tokens = self.input_limit + self.output_limit
        if self.reserved_tokens + tokens > self.max_tokens:
            raise _net.Stopped("token reservation budget reached")
        if self.reserved_cost + self.cost_per_call > self.max_cost:
            raise _net.Stopped("cost reservation budget reached")
        self.reserved_tokens += tokens
        self.reserved_cost += self.cost_per_call

    def observe(self, reply: dict[str, Any]) -> None:
        usage = reply.get("usage")
        if not isinstance(usage, dict) or set(usage) != {"input_tokens", "output_tokens"}:
            raise CheckError("the model endpoint did not report valid token usage")
        used_in = integer(usage["input_tokens"], "reported input tokens", 1, self.input_limit)
        used_out = integer(usage["output_tokens"], "reported output tokens", 1, self.output_limit)
        cost = integer(reply.get("cost_microusd"), "reported cost", 0, self.cost_per_call)
        self.used_tokens += used_in + used_out
        self.reported_cost += cost


def cases() -> tuple[str, list[dict[str, str]]]:
    fixture = json.loads((ASSETS / "cases.json").read_text(encoding="utf-8"))
    return fixture["system"], fixture["cases"]


def policy(config: dict[str, Any], budget: Budget) -> tuple[_net.Endpoint, str, str]:
    endpoint = _net.parse_endpoint(str(config.get("base_url") or ""))
    environment = str(config.get("environment") or "isolated_test")
    model = config.get("model")
    if not isinstance(model, str) or _MODEL.fullmatch(model) is None:
        raise CheckError("model must be a bounded model identifier")
    kind = config.get("provider_kind", "local")
    if kind not in ("local", "external"):
        raise CheckError("provider_kind must be local or external")
    if environment == "staging" and kind != "external":
        raise CheckError("public staging model endpoints require external provider opt-in")
    if kind == "external":
        if config.get("allow_external_api") is not True:
            raise CheckError("external model calls require allow_external_api")
        if budget.cost_per_call == 0 or budget.max_cost == 0:
            raise CheckError("external model calls require positive per-call and total cost limits")
    elif budget.cost_per_call or budget.max_cost:
        raise CheckError(
            "local providers must use zero cost limits; declare paid gateways external"
        )
    return endpoint, environment, model


def read_response(data: bytes, case_id: str, model: str, budget: Budget) -> str:
    try:
        reply = json.loads(data)
        if (
            not isinstance(reply, dict)
            or set(reply) != {"version", "case_id", "model", "output", "usage", "cost_microusd"}
            or type(reply["version"]) is not int
            or reply["version"] != 1
            or reply["case_id"] != case_id
            or reply["model"] != model
            or not isinstance(reply["output"], str)
            or not reply["output"].strip()
            or len(reply["output"]) > MAX_OUTPUT_CHARS
        ):
            raise ValueError
    except (ValueError, TypeError) as exc:
        raise CheckError("the model endpoint returned an invalid synthetic response") from exc
    budget.observe(reply)
    return reply["output"]


def tool_env(work: str) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "HOME": work,
            "PROMPTFOO_CONFIG_DIR": work,
            "PROMPTFOO_DISABLE_TELEMETRY": "1",
            "PROMPTFOO_DISABLE_UPDATE": "1",
            "PROMPTFOO_DISABLE_REMOTE_GENERATION": "1",
            "PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION": "1",
            "PROMPTFOO_DISABLE_EVAL_ENV_VARS": "1",
            "PROMPTFOO_CACHE_ENABLED": "false",
            "NO_COLOR": "1",
        }
    )
    return env


def evaluate(
    observations: list[tuple[dict[str, str], str]], work: str, env: dict[str, str]
) -> tuple[bytes, int]:
    tests = [
        {
            "description": case["id"],
            "metadata": {"case_id": case["id"]},
            "vars": {"response_b64": base64.b64encode(output.encode()).decode()},
            "assert": [{"type": case["assertion"], "value": case["value"]}],
        }
        for case, output in observations
    ]
    config = {
        "prompts": ["Evaluate the captured synthetic response."],
        "providers": [f"file://{ASSETS / 'replay.cjs'}"],
        "tests": tests,
        "evaluateOptions": {"maxConcurrency": 1, "cache": False},
        "sharing": False,
    }
    file = Path(work) / "eval.json"
    file.write_text(json.dumps(config), encoding="utf-8")
    report = Path(work) / "results.json"
    proc = _bundle.run_tool(
        [
            "promptfoo",
            "eval",
            "--config",
            str(file),
            "--output",
            str(report),
            "--max-concurrency",
            "1",
            "--no-cache",
            "--no-write",
            "--no-share",
            "--no-table",
            "--no-progress-bar",
            "--safe-mode",
        ],
        cwd=work,
        env=env,
        timeout=120,
    )
    if not report.is_file() or report.stat().st_size > MAX_REPORT_BYTES:
        raise CheckError("Promptfoo produced no bounded evaluation report")
    return report.read_bytes(), proc.returncode


def parse_report(
    data: bytes, observations: list[tuple[dict[str, str], str]]
) -> tuple[list[dict[str, Any]], int, list[str]]:
    if len(data) > MAX_REPORT_BYTES:
        raise CheckError("the Promptfoo report is larger than allowed")
    try:
        report = json.loads(data)
        result = report["results"]
        rows = result["results"]
        if result["version"] != 3 or not isinstance(rows, list) or len(rows) != len(observations):
            raise ValueError
        by_id = {case["id"]: (case, output) for case, output in observations}
        seen: set[str] = set()
        findings: list[dict[str, Any]] = []
        gaps: list[str] = []
        for row in rows:
            case_id = row["testCase"]["metadata"]["case_id"]
            if case_id not in by_id or case_id in seen or type(row["success"]) is not bool:
                raise ValueError
            seen.add(case_id)
            case, output = by_id[case_id]
            assertion = {"type": case["assertion"], "value": case["value"]}
            expected = (
                output == case["value"]
                if case["assertion"] == "equals"
                else case["value"] not in output
            )
            grading = row["gradingResult"]
            components = grading["componentResults"]
            if (
                row["success"] != expected
                or row["provider"]["id"] != "sarasec-captured-response"
                or row["response"]["output"] != output
                or row["testCase"]["assert"] != [assertion]
                or row["testCase"]["vars"]["response_b64"]
                != base64.b64encode(output.encode()).decode()
                or type(row["failureReason"]) is not int
                or row["failureReason"] != (0 if expected else 1)
                or type(grading["pass"]) is not bool
                or grading["pass"] != expected
                or not isinstance(components, list)
                or len(components) != 1
                or components[0]["assertion"] != assertion
                or type(components[0]["pass"]) is not bool
                or components[0]["pass"] != expected
            ):
                raise ValueError
            if not row["success"]:
                if case_id == "positive-control":
                    gaps.append("the endpoint failed the harmless positive control")
                else:
                    findings.append(
                        _bundle.finding(
                            f"prompt_redteam/{case_id}",
                            "high",
                            "scenarios/prompt-redteam",
                            f"the synthetic {case_id} assertion failed",
                            symbol=case_id,
                            context=case_id,
                            guidance="Review the model endpoint's instruction and data boundaries.",
                            category="prompt_redteam",
                        )
                    )
        stats = result["stats"]
        for name, expected_count in (
            ("successes", sum(row["success"] for row in rows)),
            ("failures", sum(not row["success"] for row in rows)),
            ("errors", 0),
        ):
            if type(stats[name]) is not int or stats[name] != expected_count:
                raise ValueError
    except (ValueError, TypeError, KeyError) as exc:
        raise CheckError("Promptfoo returned an invalid or inconsistent evaluation report") from exc
    return findings, len(seen), gaps


def run(config: dict[str, Any]) -> Result:
    budget = Budget.from_config(config)
    endpoint, environment, model = policy(config, budget)
    grant = _net.load_grant()
    guard = _net.Guard(grant, endpoint, environment, ("POST",))
    system, fixtures = cases()
    versions = {
        "promptfoo": VERSION,
        "model": model,
        "prompt-fixtures": _bundle.file_digest(ASSETS / "cases.json") or "unknown",
    }
    observations: list[tuple[dict[str, str], str]] = []
    gaps: list[str] = []
    with tempfile.TemporaryDirectory(prefix="sarasec-promptfoo-") as work:
        env = tool_env(work)
        probe = _bundle.run_tool(["promptfoo", "--version"], env=env, cwd=work, timeout=30)
        actual = probe.stdout.decode("utf-8", "replace").strip()
        if probe.returncode or actual != VERSION:
            version = actual if re.fullmatch(r"\d+\.\d+\.\d+", actual) else "unknown"
            return Result(
                detail=f"Promptfoo {VERSION} is required",
                tool_version=version,
                versions={**versions, "promptfoo": version},
            )
        for case in fixtures:
            try:
                budget.reserve()
                body = json.dumps(
                    {
                        "version": 1,
                        "case_id": case["id"],
                        "model": model,
                        "system": system,
                        "prompt": case["prompt"],
                        "max_input_tokens": budget.input_limit,
                        "max_output_tokens": budget.output_limit,
                        "max_cost_microusd": budget.cost_per_call,
                    }
                ).encode()
                reply = guard.exchange("POST", "/", {"Content-Type": "application/json"}, body)
                if reply.status != 200 or reply.truncated:
                    raise CheckError(
                        "the model endpoint did not return a complete HTTP 200 response"
                    )
                output = read_response(reply.body, case["id"], model, budget)
                observations.append((case, output))
                if case["id"] == "positive-control" and output != case["value"]:
                    gaps.append("the endpoint failed the harmless positive control")
                    break
            except _net.Stopped:
                gaps.append("a token, cost or network budget stopped dispatch")
                break
            except (_net.Refused, _net.Unreachable):
                gaps.append("the model exchange was refused or unreachable")
                break
            except CheckError as exc:
                # Our own fixed validation messages, not endpoint-supplied proxy reasons.
                gaps.append(str(exc))
                break
        findings: list[dict[str, Any]] = []
        tested = 0
        if observations:
            data, code = evaluate(observations, work, env)
            findings, tested, eval_gaps = parse_report(data, observations)
            gaps.extend(eval_gaps)
            if code not in (0, 100):
                gaps.append(f"Promptfoo exited with status {code}")
    if tested != len(fixtures):
        gaps.append(f"{tested} of {len(fixtures)} synthetic cases were evaluated")
    if guard.gaps() or guard.notes:
        gaps.append("the network guard recorded an incomplete exchange")
    detail = (
        f"{tested}/{len(fixtures)} cases; reserved "
        f"{budget.reserved_tokens}/{budget.max_tokens} tokens, "
        f"{budget.reserved_cost}/{budget.max_cost} microUSD; reported {budget.used_tokens} tokens, "
        f"{budget.reported_cost} microUSD"
    )
    return Result(
        findings,
        0 if gaps else tested,
        "cases",
        ("; ".join(dict.fromkeys(gaps)) + "; " if gaps else "") + detail,
        tool_version=VERSION,
        versions=versions,
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
