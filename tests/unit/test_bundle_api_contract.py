"""Default security bundle: the Schemathesis API contract check against a synthetic local API."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

import api_contract_check
import pytest
from _bundle import CheckError
from api_support import Api, serve
from bundle_support import SECURITY_ID, fake_tool, module_of, run_key

from sarasec.core.planner import Context
from sarasec.findings.models import ModuleStatus, RunRecord

POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)
REAL = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("schemathesis") is None,
    reason="needs the schemathesis CLI",
)
KEY = "security.api_contract"
AUTH = ["Authorization: Bearer alice-token"]


def operation(method: str, summary: str) -> dict[str, Any]:
    return {
        "operationId": summary,
        "parameters": [
            {
                "name": "id",
                "in": "path",
                "required": True,
                "schema": {"type": "integer", "minimum": 1},
            }
        ],
        "responses": {
            "200": {
                "description": "ok",
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "required": ["id", "owner"],
                            "properties": {"id": {"type": "integer"}, "owner": {"type": "string"}},
                        }
                    }
                },
            },
            "204": {"description": "deleted"},
            "401": {"description": "no credential"},
            "403": {"description": "forbidden"},
            "404": {"description": "none"},
            "422": {"description": "bad id"},
        },
    }


SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "orders", "version": "1"},
    "paths": {
        "/health": {
            "get": {
                "operationId": "health",
                "responses": {
                    "200": {
                        "description": "ok",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["status"],
                                    "properties": {"status": {"type": "string"}},
                                }
                            }
                        },
                    }
                },
            }
        },
        "/orders/{id}": {
            "get": operation("get", "getOrder"),
            "delete": operation("delete", "deleteOrder"),
        },
    },
}


def settings(api: Api | Any, **over: Any) -> dict[str, Any]:
    return {"base_url": api.url, "headers": AUTH, "max_examples": 3, **over}


def grant(api: Api, **over: Any) -> dict[str, Any]:
    tests = {
        "allowed_environments": ["isolated_test"],
        "allowed_hosts": [api.authority],
        "max_requests": 200,
        **over,
    }
    return {"environments": ["isolated_test"], "network_tests": tests}


def stub_tool(tmp_path: Path) -> Path:
    """A schemathesis stand-in for tests that must fail before the tool would do anything."""
    bin_dir = tmp_path / "stub-bin"
    fake_tool(bin_dir, "schemathesis", "print('schemathesis, version 4.0.0')")
    return bin_dir


def run(
    tmp_path: Path,
    repo: Path,
    api: Api,
    config: dict[str, Any] | None = None,
    stub: bool = False,
    **over: Any,
) -> RunRecord:
    return run_key(
        tmp_path,
        repo,
        KEY,
        config if config is not None else settings(api),
        dynamic=grant(api, **over),
        bin_dir=stub_tool(tmp_path) if stub else None,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "openapi.json").write_text(json.dumps(SPEC), encoding="utf-8")
    return root


@REAL
def test_a_conforming_api_passes_with_operations_counted(tmp_path: Path, repo: Path) -> None:
    with serve() as api:
        record = run(tmp_path, repo, api)
    module = module_of(record)
    assert module.status is ModuleStatus.PASSED, module.reason
    assert module.coverage is not None and module.coverage.unit == "operations"
    assert module.coverage.analyzed == 2
    assert module.plugin is not None and module.plugin.plugin_id == SECURITY_ID
    assert {"schemathesis", "openapi-schema"} <= set(record.scanner_versions)


@REAL
def test_a_response_that_breaks_the_contract_is_a_finding(tmp_path: Path, repo: Path) -> None:
    with serve() as api:
        api.broken_contract = True
        record = run(tmp_path, repo, api)
    module = module_of(record)
    assert module.status is ModuleStatus.FINDINGS
    (found,) = module.findings
    assert found.rule_id == "api_contract/ST108" and found.symbol == "GET /orders/{id}"
    assert found.path == "openapi.json" and found.category == "api_contract"
    assert "alice-token" not in record.model_dump_json()


@REAL
def test_mutating_operations_are_not_called_unless_asked(tmp_path: Path, repo: Path) -> None:
    admin = ["Authorization: Bearer admin-token"]
    with serve() as api:
        record = run(tmp_path, repo, api, settings(api, headers=admin))
        assert api.deleted == [] and {m for m, _, _ in api.seen} == {"GET"}
        assert module_of(record).status is ModuleStatus.PASSED
        assert "only GET, HEAD and OPTIONS" in (module_of(record).coverage.detail or "")  # type: ignore[union-attr]


@REAL
def test_unsafe_methods_run_only_with_the_opt_in(tmp_path: Path, repo: Path) -> None:
    admin = ["Authorization: Bearer admin-token"]
    with serve() as api:
        run(tmp_path, repo, api, settings(api, headers=admin, allow_unsafe_methods=True))
        assert "DELETE" in {m for m, _, _ in api.seen}


@REAL
def test_an_operation_that_only_answers_401_is_not_counted_as_tested(
    tmp_path: Path, repo: Path
) -> None:
    with serve() as api:
        record = run(tmp_path, repo, api, settings(api, headers=[]))
    module = module_of(record)
    assert module.status is ModuleStatus.INCOMPLETE
    assert "401/403" in (module.reason or "")


@REAL
def test_the_request_budget_makes_the_run_incomplete_without_invented_failures(
    tmp_path: Path, repo: Path
) -> None:
    with serve() as api:
        record = run(tmp_path, repo, api, max_requests=3)
    module = module_of(record)
    assert module.status is ModuleStatus.INCOMPLETE
    assert len(api.seen) == 3 and "request budget of 3" in (module.reason or "")
    assert not module.findings, "requests the proxy dropped must not become API failures"


@POSIX
def test_an_unlisted_host_is_refused_before_any_request(tmp_path: Path, repo: Path) -> None:
    with serve() as api:
        record = run(
            tmp_path,
            repo,
            api,
            settings(api, base_url=api.url.replace("127.0.0.1", "localhost")),
            stub=True,
        )
    assert module_of(record).status is ModuleStatus.ERROR and api.seen == []


@POSIX
def test_a_public_target_is_refused_because_only_isolated_fixtures_are_tested(
    tmp_path: Path, repo: Path
) -> None:
    with serve() as api:
        record = run(
            tmp_path, repo, api, settings(api, base_url="https://api.example.test"), stub=True
        )
    assert module_of(record).status is ModuleStatus.ERROR and api.seen == []


@POSIX
def test_without_a_manifest_grant_nothing_runs(tmp_path: Path, repo: Path) -> None:
    with serve() as api:
        record = run_key(tmp_path, repo, KEY, settings(api))
        pr = run_key(
            tmp_path, repo, KEY, settings(api), dynamic=grant(api), context=Context.PULL_REQUEST
        )
    assert module_of(record).status is ModuleStatus.SKIPPED
    assert module_of(pr).status in (ModuleStatus.SKIPPED, ModuleStatus.NOT_APPLICABLE)
    assert api.seen == []


@POSIX
def test_a_missing_contract_file_is_an_error(tmp_path: Path, repo: Path) -> None:
    (repo / "openapi.json").unlink()
    with serve() as api:
        record = run(tmp_path, repo, api, stub=True)
    assert module_of(record).status is ModuleStatus.ERROR and api.seen == []


@POSIX
def test_an_unsupported_schemathesis_major_is_incomplete(tmp_path: Path, repo: Path) -> None:
    bin_dir = tmp_path / "bin"
    fake_tool(bin_dir, "schemathesis", "print('schemathesis, version 3.39.0')")
    with serve() as api:
        record = run_key(tmp_path, repo, KEY, settings(api), dynamic=grant(api), bin_dir=bin_dir)
    module = module_of(record)
    assert module.status is ModuleStatus.INCOMPLETE and "pinned to 4.x" in (module.reason or "")
    assert api.seen == []


@POSIX
def test_a_missing_tool_is_incomplete(tmp_path: Path, repo: Path) -> None:
    from bundle_support import python_only_path

    with serve() as api:
        record = run_key(
            tmp_path,
            repo,
            KEY,
            settings(api),
            dynamic=grant(api),
            search_path=python_only_path(tmp_path / "py"),
        )
    module = module_of(record)
    assert module.status is ModuleStatus.INCOMPLETE and "schemathesis" in (module.reason or "")


def report(**over: Any) -> bytes:
    body: dict[str, Any] = {
        "operations": {"total": 2, "selected": 2, "tested": 2, "errored": 0},
        "failures": [],
        "errors": [],
        "warnings": {},
        "stop_reason": "completed",
    }
    body.update(over)
    return json.dumps(body).encode()


def test_failures_become_one_finding_per_operation() -> None:
    failures = [
        {
            "code": "ST101",
            "title": "Server error",
            "severity": "critical",
            "operations": ["GET /a", "GET /b", "GET /a"],
        }
    ]
    findings, tested, selected, gaps = api_contract_check.parse_report(
        report(failures=failures), "openapi.json"
    )
    assert (tested, selected, gaps) == (2, 2, [])
    assert [f["symbol"] for f in findings] == ["GET /a", "GET /b"]
    assert {f["severity"] for f in findings} == {"critical"}
    assert findings[0]["rule_id"] == "api_contract/ST101"


@pytest.mark.parametrize(
    ("over", "expected"),
    [
        ({"stop_reason": "interrupted"}, "stopped early"),
        ({"operations": {"total": 2, "selected": 2, "tested": 1, "errored": 1}}, "error"),
        ({"errors": [{"x": 1}]}, "error"),
        ({"warnings": {"missing_auth": ["GET /a"]}}, "401/403"),
        ({"warnings": {"not_served": ["GET /a"]}}, "not served"),
        ({"warnings": {"rate_limited": ["GET /a"]}}, "rate limited"),
        ({"operations": {"total": 2, "selected": 2, "tested": 1, "errored": 0}}, "not tested"),
        ({"warnings": {"missing_deserializer": ["GET /a"]}}, "could not be checked"),
        ({"warnings": {"method_not_allowed": ["GET /a"]}}, "405"),
    ],
)
def test_anything_that_stopped_an_operation_is_a_gap(over: dict[str, Any], expected: str) -> None:
    _, _, _, gaps = api_contract_check.parse_report(report(**over), "openapi.json")
    assert any(expected in gap for gap in gaps)


@pytest.mark.parametrize(
    "data",
    [
        b"{",
        b"[]",
        report(operations={"total": 2, "selected": 1, "tested": 2, "errored": 0}),
        report(operations={"total": 2, "selected": 2, "tested": -1, "errored": 0}),
        report(failures="x"),
        report(operations={}),
        report(failures=[{"code": 1}]),
    ],
)
def test_a_malformed_report_is_an_error(data: bytes) -> None:
    with pytest.raises(CheckError):
        api_contract_check.parse_report(data, "openapi.json")


def test_header_settings_are_validated() -> None:
    assert api_contract_check.headers_from({"headers": ["X-Key: v"]}) == [("X-Key", "v")]
    for bad in (["Host: evil"], ["no colon"], ["X: a\nb"], ["A: 1"] * 9, "X: 1", [1]):
        with pytest.raises(CheckError):
            api_contract_check.headers_from({"headers": bad})


def test_only_references_inside_the_file_are_accepted(tmp_path: Path) -> None:
    local = tmp_path / "a.json"
    local.write_text(json.dumps({"x": {"$ref": "#/components/schemas/A"}}), encoding="utf-8")
    assert api_contract_check.external_references(local) == []
    remote = tmp_path / "b.json"
    remote.write_text(
        json.dumps({"a": [{"schema": {"$ref": "http://169.254.169.254/x"}}], "$id": "//h/s"}),
        encoding="utf-8",
    )
    assert api_contract_check.external_references(remote) == ["//h/s", "http://169.254.169.254/x"]
    # JSON escapes cannot hide a reference from a structural read.
    escaped = tmp_path / "c.json"
    escaped.write_text('{"\\u0024ref": "https://evil.test/s"}', encoding="utf-8")
    assert api_contract_check.external_references(escaped) == ["https://evil.test/s"]
    text = tmp_path / "d.yaml"
    text.write_text("a:\n  $ref: ./other.yaml#/x\n  b: {'$ref': '#/ok'}\n", encoding="utf-8")
    assert api_contract_check.external_references(text) == ["./other.yaml#/x"]
    # Keys are judged after decoding, so a YAML escape cannot hide a reference.
    encoded = tmp_path / "e.yaml"
    encoded.write_text('a:\n  "\\u0024ref": "http://unlisted.example/s.json"\n', encoding="utf-8")
    assert api_contract_check.external_references(encoded) == ["http://unlisted.example/s.json"]
    # Aliases share objects; a file built to explode when expanded stays cheap.
    bomb = tmp_path / "f.yaml"
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}, *a{i - 1}, *a{i - 1}]" for i in range(1, 30)]
    bomb.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert api_contract_check.external_references(bomb) == []


@POSIX
def test_a_remote_reference_in_the_contract_never_reaches_the_network(
    tmp_path: Path, repo: Path
) -> None:
    with serve() as api, serve() as elsewhere:
        spec = {**SPEC, "x-ref": {"$ref": f"{elsewhere.url}/leak.json"}}
        (repo / "openapi.json").write_text(json.dumps(spec), encoding="utf-8")
        record = run(tmp_path, repo, api, stub=True)
    module = module_of(record)
    assert module.status is ModuleStatus.ERROR
    assert "refers outside itself" in (module.reason or "")
    assert api.seen == [] and elsewhere.seen == []


def test_header_values_are_scrubbed_from_diagnostics() -> None:
    text = api_contract_check._scrub(
        "bad header Bearer s3cret here", [("Authorization", "Bearer s3cret")]
    )
    assert "s3cret" not in text
