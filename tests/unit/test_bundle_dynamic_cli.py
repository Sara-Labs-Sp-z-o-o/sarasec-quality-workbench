"""The dynamic security checks through the CLI and the real OS sandbox, with network granted."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
from api_support import Api, serve
from typer.testing import CliRunner

from sarasec.cli.app import app
from sarasec.core.executor import sandbox_available

runner = CliRunner()
SECURITY = "org.sarasec.security"
needs_sandbox = pytest.mark.skipif(
    sys.platform == "win32" or not sandbox_available(), reason="no OS sandbox on this host"
)
MATRIX = {
    "version": 1,
    "personas": {
        "alice": {"headers": {"Authorization": "Bearer alice-token"}},
        "bob": {"headers": {"Authorization": "Bearer bob-token"}},
    },
    "cases": [
        {"id": "own", "persona": "alice", "method": "GET", "path": "/orders/1", "expect": "allow"},
        {"id": "bobs", "persona": "bob", "method": "GET", "path": "/orders/2", "expect": "allow"},
        {"id": "other", "persona": "bob", "method": "GET", "path": "/orders/1", "expect": "deny"},
    ],
}
SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "t", "version": "1"},
    "paths": {
        "/health": {"get": {"operationId": "health", "responses": {"200": {"description": "ok"}}}}
    },
}


def manifest(api: Api, key: str, settings: dict[str, Any], network: str = "allowed") -> str:
    check = key.split(".", 1)[1]
    return json.dumps(
        {
            "schema_version": 1,
            "target": {
                "id": "demo",
                "repository": "example-org/demo",
                "languages": ["python"],
                "environments": ["isolated_test"],
            },
            "execution": {"network": network},
            "network_tests": {
                "allowed_environments": ["isolated_test"],
                "allowed_hosts": [api.authority],
                "max_requests": 200,
            },
            "profiles": {"p": [key]},
            "plugin_checks": {
                f"{SECURITY}/{check}": {
                    "mode": "audit",
                    "settings": {"base_url": api.url, **settings},
                }
            },
        }
    )


def invoke(tmp_path: Path, repo: Path, text: str, exits: tuple[int, ...] = (0,)) -> dict[str, Any]:
    path = tmp_path / "m.json"
    path.write_text(text)
    assert runner.invoke(app, ["plugins", "bundle", "add"]).exit_code == 0
    result = runner.invoke(
        app, ["run", "--manifest", str(path), "--repo", str(repo), "--profile", "p", "--json"]
    )
    assert result.exit_code in exits, result.output
    record: dict[str, Any] = json.loads(result.output)
    return record


@needs_sandbox
def test_the_authorization_runner_detects_bola_inside_the_sandbox(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "sarasec-authorization.json").write_text(json.dumps(MATRIX))
    before = sorted(p.name for p in repo.rglob("*"))
    with serve(vulnerable=True) as api:
        record = invoke(tmp_path, repo, manifest(api, "security.authorization", {}))
    (module,) = record["modules"]
    assert module["status"] == "findings"
    assert [f["rule_id"] for f in module["findings"]] == ["authorization/bola"]
    assert sorted(p.name for p in repo.rglob("*")) == before


@needs_sandbox
def test_without_execution_network_the_sandbox_run_is_skipped(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "sarasec-authorization.json").write_text(json.dumps(MATRIX))
    with serve(vulnerable=True) as api:
        record = invoke(
            tmp_path, repo, manifest(api, "security.authorization", {}, "denied"), exits=(2,)
        )
        assert api.seen == []
    assert record["modules"][0]["status"] == "skipped" and record["status"] == "incomplete"


@needs_sandbox
@pytest.mark.skipif(shutil.which("schemathesis") is None, reason="needs the schemathesis CLI")
def test_schemathesis_runs_inside_the_sandbox_through_the_guard(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "openapi.json").write_text(json.dumps(SPEC))
    before = sorted(p.name for p in repo.rglob("*"))
    with serve() as api:
        record = invoke(tmp_path, repo, manifest(api, "security.api_contract", {"max_examples": 2}))
        assert {m for m, _, _ in api.seen} == {"GET"}
    (module,) = record["modules"]
    assert module["status"] == "passed", module
    assert module["coverage"]["unit"] == "operations"
    assert sorted(p.name for p in repo.rglob("*")) == before
