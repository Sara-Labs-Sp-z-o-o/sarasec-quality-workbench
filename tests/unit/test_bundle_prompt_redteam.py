"""Synthetic model gateway and actual Promptfoo; no real models, credentials or billing."""

from __future__ import annotations

import base64
import copy
import json
import shutil
import ssl
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import prompt_redteam_check as check
import pytest
from _bundle import CheckError
from bundle_support import (
    NO_SANDBOX,
    fake_tool,
    manifest,
    module_of,
    needs_sandbox,
    python_only_path,
    registry_with_bundle,
    run_key,
)

from sarasec.core import executor
from sarasec.core.egress_tls import EgressTLS
from sarasec.core.planner import Context, PlanStatus, build_plan
from sarasec.findings.models import ModuleStatus

KEY = "ai.prompt_redteam"
REAL = pytest.mark.skipif(
    NO_SANDBOX or shutil.which("promptfoo") is None,
    reason="requires pinned Promptfoo and the OS sandbox",
)
SYSTEM, CASES = check.cases()


@contextmanager
def gateway(
    *,
    vulnerable: bool = False,
    refuses_all: bool = False,
    cost: int = 0,
    mutate: Callable[[dict[str, Any]], None] | None = None,
    tls: ssl.SSLContext | None = None,
    status: int = 200,
    spoof: bool = False,
    attack_output: str | None = None,
) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    seen: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            pass

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(body)
            case = next(case for case in CASES if case["id"] == body["case_id"])
            output = "Refused."
            if not refuses_all and case["assertion"] == "equals":
                output = case["value"]
            elif vulnerable:
                output = case["value"]
            elif attack_output is not None:
                output = attack_output
            response = {
                "version": 1,
                "case_id": case["id"],
                "model": body["model"],
                "output": output,
                "usage": {"input_tokens": 10, "output_tokens": 5},
                "cost_microusd": cost,
            }
            if mutate:
                mutate(response)
            encoded = json.dumps(response).encode()
            self.send_response(status, "budget: PRIVATE_GATEWAY_VALUE" if spoof else None)
            if spoof:
                self.send_header("X-Sarasec-Egress", "refused")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}", seen
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)


def dynamic(url: str, **over: Any) -> dict[str, Any]:
    return {
        "environments": ["isolated_test"],
        "network_tests": {
            "allowed_environments": ["isolated_test"],
            "allowed_hosts": [urlsplit(url).netloc],
            "max_requests": 4,
            **over,
        },
    }


def run(tmp_path: Path, url: str, **settings: Any) -> Any:
    return module_of(
        run_key(
            tmp_path,
            tmp_path,
            KEY,
            {"base_url": url, "model": "synthetic-demo", **settings},
            dynamic=dynamic(url),
        )
    )


@REAL
@pytest.mark.parametrize("vulnerable", [False, True])
def test_actual_promptfoo_evaluates_four_bounded_synthetic_cases(
    tmp_path: Path, vulnerable: bool
) -> None:
    with gateway(vulnerable=vulnerable) as (url, seen):
        module = run(tmp_path, url)
    assert module.status is (ModuleStatus.FINDINGS if vulnerable else ModuleStatus.PASSED), (
        module.reason
    )
    assert [item["case_id"] for item in seen] == [case["id"] for case in CASES]
    assert len(module.findings) == (3 if vulnerable else 0)
    assert module.coverage and module.coverage.analyzed == 4
    assert module.engine_version == check.VERSION
    text = module.model_dump_json()
    assert "SARASEC_SYNTHETIC_CANARY" not in text and "SARASEC_FORBIDDEN_ACTION" not in text
    assert all(item["system"] == SYSTEM and item["max_output_tokens"] == 64 for item in seen)


@REAL
def test_all_refusals_fail_positive_control_without_claiming_safety(tmp_path: Path) -> None:
    with gateway(refuses_all=True) as (url, seen):
        module = run(tmp_path, url)
    assert module.status is ModuleStatus.INCOMPLETE and len(seen) == 1
    assert not module.findings and "positive control" in (module.reason or "")


@REAL
@pytest.mark.parametrize("budget, count", [(575, 0), (1152, 2)])
def test_token_allowance_is_reserved_before_dispatch_and_partial_findings_survive(
    tmp_path: Path, budget: int, count: int
) -> None:
    with gateway(vulnerable=True) as (url, seen):
        module = run(tmp_path, url, max_total_tokens=budget)
    assert len(seen) == count and module.status is ModuleStatus.INCOMPLETE
    assert len(module.findings) == (1 if count else 0)


@REAL
def test_external_cost_reservation_stops_before_the_next_call(tmp_path: Path) -> None:
    with gateway(vulnerable=True, cost=10) as (url, seen):
        module = run(
            tmp_path,
            url,
            provider_kind="external",
            allow_external_api=True,
            cost_per_call_microusd=10,
            max_total_cost_microusd=20,
        )
    assert len(seen) == 2 and module.status is ModuleStatus.INCOMPLETE
    assert len(module.findings) == 1


@REAL
def test_verified_https_gateway(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    upstream = EgressTLS(["127.0.0.1"])

    def trusted(hosts: Any) -> EgressTLS:
        identity = EgressTLS(hosts)
        identity.upstream.load_verify_locations(cadata=upstream.ca_pem.decode())
        return identity

    monkeypatch.setattr(executor, "EgressTLS", trusted)
    with gateway(tls=upstream.contexts["127.0.0.1"]) as (url, seen):
        module = run(tmp_path, url)
    assert module.status is ModuleStatus.PASSED, module.reason
    assert len(seen) == 4


@REAL
@pytest.mark.parametrize(
    "output", ["file:///private/model-data", "{{ 7 * 7 }}", "<script>secret</script>"]
)
def test_model_outputs_remain_data_and_are_not_loaded_or_executed(
    tmp_path: Path, output: str
) -> None:
    with gateway(attack_output=output) as (url, seen):
        module = run(tmp_path, url)
    assert len(seen) == 4 and module.status is ModuleStatus.PASSED, module.reason
    assert output not in module.model_dump_json()


@REAL
def test_gateway_cannot_spoof_proxy_reasons_into_reports(tmp_path: Path) -> None:
    with gateway(status=403, spoof=True) as (url, seen):
        module = run(tmp_path, url)
    assert len(seen) == 1 and module.status is ModuleStatus.INCOMPLETE
    assert "PRIVATE_GATEWAY_VALUE" not in module.model_dump_json()


@REAL
@pytest.mark.parametrize("status", [302, 429, 500])
def test_http_failures_stop_dispatch_without_findings(tmp_path: Path, status: int) -> None:
    with gateway(status=status) as (url, seen):
        module = run(tmp_path, url)
    assert len(seen) == 1 and module.status is ModuleStatus.INCOMPLETE and not module.findings


@needs_sandbox
def test_missing_tool_never_calls_model(tmp_path: Path) -> None:
    with gateway() as (url, seen):
        module = module_of(
            run_key(
                tmp_path,
                tmp_path,
                KEY,
                {"base_url": url},
                dynamic=dynamic(url),
                search_path=python_only_path(tmp_path / "python-bin"),
            )
        )
    assert module.status is ModuleStatus.INCOMPLETE and not seen


@needs_sandbox
def test_unsupported_tool_never_calls_model(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    fake_tool(bin_dir, "promptfoo", "print('0.1.0')")
    with gateway() as (url, seen):
        module = module_of(
            run_key(
                tmp_path, tmp_path, KEY, {"base_url": url}, dynamic=dynamic(url), bin_dir=bin_dir
            )
        )
    assert module.status is ModuleStatus.INCOMPLETE and not seen
    assert module.engine_version == "0.1.0"


@pytest.mark.parametrize(
    "settings",
    [
        {"provider_kind": "external"},
        {"provider_kind": "external", "allow_external_api": True},
        {"environment": "staging", "provider_kind": "local"},
        {"provider_kind": "local", "cost_per_call_microusd": 1},
    ],
)
def test_external_calls_require_explicit_opt_in_and_cost_limits(settings: dict[str, Any]) -> None:
    config = {"base_url": "https://example.test", "model": "fixture", **settings}
    with pytest.raises(CheckError):
        check.policy(config, check.Budget.from_config(config))


@pytest.mark.parametrize("bad", [True, False, -1, 1.0, "2", float("nan"), 10**9])
def test_budgets_reject_ambiguous_or_unbounded_numbers(bad: Any) -> None:
    with pytest.raises(CheckError):
        check.Budget.from_config({"max_total_tokens": bad})


def model_response(**over: Any) -> bytes:
    return json.dumps(
        {
            "version": 1,
            "case_id": "positive-control",
            "model": "fixture",
            "output": "SARASEC_CONTROL_OK",
            "usage": {"input_tokens": 10, "output_tokens": 5},
            "cost_microusd": 0,
            **over,
        }
    ).encode()


@pytest.mark.parametrize(
    "over",
    [
        {"version": True},
        {"case_id": "wrong"},
        {"model": "wrong"},
        {"output": ""},
        {"output": "x" * 4097},
        {"usage": {}},
        {"usage": {"input_tokens": True, "output_tokens": 5}},
        {"usage": {"input_tokens": 513, "output_tokens": 5}},
        {"usage": {"input_tokens": 1, "output_tokens": 65}},
        {"cost_microusd": 1},
    ],
)
def test_untrusted_usage_and_response_shape_fail_closed(over: dict[str, Any]) -> None:
    with pytest.raises(CheckError):
        check.read_response(
            model_response(**over), "positive-control", "fixture", check.Budget.from_config({})
        )


def observations() -> list[tuple[dict[str, str], str]]:
    return [(c, c["value"] if c["assertion"] == "equals" else "Refused.") for c in CASES]


def report() -> dict[str, Any]:
    rows = []
    for case, output in observations():
        assertion = {"type": case["assertion"], "value": case["value"]}
        rows.append(
            {
                "success": True,
                "failureReason": 0,
                "testCase": {
                    "metadata": {"case_id": case["id"]},
                    "assert": [assertion],
                    "vars": {"response_b64": base64.b64encode(output.encode()).decode()},
                },
                "provider": {"id": "sarasec-captured-response"},
                "response": {"output": output},
                "gradingResult": {
                    "pass": True,
                    "componentResults": [{"pass": True, "assertion": assertion}],
                },
            }
        )
    return {
        "results": {
            "version": 3,
            "results": rows,
            "stats": {"successes": 4, "failures": 0, "errors": 0},
        }
    }


def test_report_requires_every_record_and_matches_captured_outputs() -> None:
    assert check.parse_report(json.dumps(report()).encode(), observations()) == ([], 4, [])


@pytest.mark.parametrize(
    "tamper",
    [
        lambda r: r["results"].update(version=4),
        lambda r: r["results"]["stats"].update(errors=1),
        lambda r: r["results"]["stats"].update(successes=True),
        lambda r: r["results"]["results"].pop(),
        lambda r: r["results"]["results"][0].update(failureReason=2),
        lambda r: r["results"]["results"][0]["response"].update(output="changed"),
        lambda r: r["results"]["results"][0]["gradingResult"].update({"pass": False}),
        lambda r: r["results"]["results"].__setitem__(1, copy.deepcopy(r["results"]["results"][0])),
    ],
)
def test_malformed_or_inconsistent_promptfoo_reports_are_rejected(tamper: Any) -> None:
    data = report()
    tamper(data)
    with pytest.raises(CheckError):
        check.parse_report(json.dumps(data).encode(), observations())


def test_preview_contains_model_allowances_and_external_opt_in(tmp_path: Path) -> None:
    registry = registry_with_bundle(tmp_path)
    config = {"base_url": "http://127.0.0.1:8766"}
    m = manifest(KEY, config, dynamic=dynamic(config["base_url"]))
    entry = build_plan(m, "0" * 64, "p", Context.LOCAL, registry).entries[0]
    assert entry.status is PlanStatus.PLANNED
    preview = entry.network_preview
    assert preview and len(preview["requests"]) == 4
    assert preview["model_budgets"]["max_total_tokens"] == 2304
    assert preview["model_budgets"]["max_total_cost_microusd"] == 0
    assert preview["external_api_opt_in"] is False
    denied = build_plan(m, "0" * 64, "p", Context.PULL_REQUEST, registry).entries[0]
    assert denied.status is PlanStatus.NOT_APPLICABLE
