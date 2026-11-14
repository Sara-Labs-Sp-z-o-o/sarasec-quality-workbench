"""Default security bundle: authorization scenarios against a synthetic local API."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import authorization_check
import pytest
from _bundle import CheckError
from api_support import Api, serve
from bundle_support import SECURITY_ID, manifest, module_of, run_key
from policy_support import sealed

from sarasec.core.planner import Context
from sarasec.findings.models import ModuleStatus, RunStatus
from sarasec.policy.engine import evaluate

POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)
KEY = "security.authorization"
PERSONAS = {
    "alice": {"headers": {"Authorization": "Bearer alice-token"}},
    "bob": {"headers": {"Authorization": "Bearer bob-token"}},
    "admin": {"headers": {"Authorization": "Bearer admin-token"}},
}
CASES: list[dict[str, Any]] = [
    {
        "id": "alice-reads-own",
        "persona": "alice",
        "method": "GET",
        "path": "/orders/1",
        "expect": "allow",
    },
    {
        "id": "bob-reads-own",
        "persona": "bob",
        "method": "GET",
        "path": "/orders/2",
        "expect": "allow",
    },
    {
        "id": "bob-reads-alices",
        "persona": "bob",
        "method": "GET",
        "path": "/orders/1",
        "expect": "deny",
    },
    {
        "id": "anonymous-reads",
        "persona": "anonymous",
        "method": "GET",
        "path": "/orders/1",
        "expect": "deny",
        "kind": "authentication",
    },
    {
        "id": "admin-reads-any",
        "persona": "admin",
        "method": "GET",
        "path": "/orders/2",
        "expect": "allow",
    },
]


def write_matrix(repo: Path, cases: list[dict[str, Any]] = CASES, **top: Any) -> None:
    document = {"version": 1, "personas": PERSONAS, "cases": cases, **top}
    (repo / "sarasec-authorization.json").write_text(json.dumps(document), encoding="utf-8")


def grant(api: Api, **over: Any) -> dict[str, Any]:
    tests = {
        "allowed_environments": ["isolated_test"],
        "allowed_hosts": [api.authority],
        "max_requests": 50,
        **over,
    }
    return {"environments": ["isolated_test"], "network_tests": tests}


def run(
    tmp_path: Path, repo: Path, api: Api, *, settings: dict[str, Any] | None = None, **over: Any
) -> Any:
    chosen = {"base_url": api.url, **(settings or {})}
    return run_key(tmp_path, repo, KEY, chosen, dynamic=grant(api, **over))


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    write_matrix(root)
    return root


@POSIX
def test_a_secure_api_passes_with_every_case_counted(tmp_path: Path, repo: Path) -> None:
    with serve() as api:
        record = run(tmp_path, repo, api)
    module = module_of(record)
    assert module.status is ModuleStatus.PASSED and not module.findings
    assert module.coverage is not None
    assert (module.coverage.analyzed, module.coverage.unit) == (5, "cases")
    assert module.plugin is not None and module.plugin.plugin_id == SECURITY_ID
    assert len(api.seen) == 5
    assert "authorization-matrix" in record.scanner_versions


@POSIX
def test_a_deliberate_bola_fixture_is_detected(tmp_path: Path, repo: Path) -> None:
    with serve(vulnerable=True) as api:
        record = run(tmp_path, repo, api)
    module = module_of(record)
    assert module.status is ModuleStatus.FINDINGS
    by_case = {f.symbol: f for f in module.findings}
    assert set(by_case) == {"bob-reads-alices"}
    found = by_case["bob-reads-alices"]
    assert found.rule_id == "authorization/bola" and found.severity.value == "high"
    assert found.path == "sarasec-authorization.json"
    assert "bob GET /orders/1 returned 200" in found.message


@POSIX
def test_a_new_bola_blocks_the_gate(tmp_path: Path, repo: Path) -> None:
    settings: dict[str, Any] = {}
    with serve() as api:
        settings["base_url"] = api.url
        dynamic = grant(api)
        baseline = run_key(tmp_path, repo, KEY, settings, mode="gate", dynamic=dynamic)
        api.vulnerable = True  # the same API regresses; its address and settings are unchanged
        head = run_key(tmp_path, repo, KEY, settings, mode="gate", dynamic=dynamic)
        base_sha = "b" * 40
        baseline = sealed(baseline.model_copy(update={"head_sha": base_sha}))
        head = sealed(head.model_copy(update={"base_sha": base_sha}))
        verdict = evaluate(
            head, manifest(KEY, settings, mode="gate", dynamic=dynamic), baseline=baseline
        )
    assert verdict.status is RunStatus.POLICY_FAILED


@POSIX
def test_credentials_never_reach_the_record(tmp_path: Path, repo: Path) -> None:
    with serve(vulnerable=True) as api:
        record = run(tmp_path, repo, api)
    assert "alice-token" not in record.model_dump_json()
    assert "bob-token" not in record.model_dump_json()


@POSIX
def test_serving_an_unauthenticated_caller_is_missing_authentication(
    tmp_path: Path, repo: Path
) -> None:
    open_route = {
        "id": "health-needs-login",
        "persona": "anonymous",
        "method": "GET",
        "path": "/health",
        "expect": "deny",
        "kind": "authentication",
    }
    write_matrix(repo, [open_route])
    with serve() as api:
        record = run(tmp_path, repo, api)
    found = module_of(record).findings[0]
    assert found.rule_id == "authorization/missing-authentication"


@POSIX
def test_an_allowed_case_that_is_refused_is_reported(tmp_path: Path, repo: Path) -> None:
    write_matrix(repo, [{**CASES[0], "path": "/orders/2"}])  # alice may not read bob's order
    with serve() as api:
        record = run(tmp_path, repo, api)
    module = module_of(record)
    assert module.status is ModuleStatus.FINDINGS
    assert module.findings[0].rule_id == "authorization/unexpected-denial"
    assert module.findings[0].severity.value == "medium"


@POSIX
def test_an_unlisted_host_is_refused_before_any_request(tmp_path: Path, repo: Path) -> None:
    with serve() as api:
        record = run(
            tmp_path, repo, api, settings={"base_url": api.url.replace("127.0.0.1", "localhost")}
        )
    assert module_of(record).status is ModuleStatus.ERROR
    assert api.seen == []


@POSIX
def test_staging_refuses_a_local_address_without_traffic(tmp_path: Path, repo: Path) -> None:
    with serve() as api:
        record = run_key(
            tmp_path,
            repo,
            KEY,
            {"base_url": api.url, "environment": "staging"},
            dynamic={
                "environments": ["staging"],
                "network_tests": {
                    "allowed_environments": ["staging"],
                    "allowed_hosts": [api.authority],
                },
            },
        )
    module = module_of(record)
    assert module.status is ModuleStatus.ERROR and "staging must be public" in (module.reason or "")
    assert api.seen == []


@POSIX
def test_an_environment_the_grant_does_not_allow_is_refused(tmp_path: Path, repo: Path) -> None:
    with serve() as api:
        record = run(tmp_path, repo, api, settings={"environment": "staging"})
    module = module_of(record)
    assert module.status is ModuleStatus.ERROR and "not allowed" in (module.reason or "")
    assert api.seen == []


@POSIX
def test_without_a_manifest_grant_nothing_runs(tmp_path: Path, repo: Path) -> None:
    with serve() as api:
        record = run_key(tmp_path, repo, KEY, {"base_url": api.url})
    assert module_of(record).status is ModuleStatus.SKIPPED
    assert api.seen == []


@POSIX
def test_pull_requests_never_get_network(tmp_path: Path, repo: Path) -> None:
    with serve() as api:
        record = run_key(
            tmp_path,
            repo,
            KEY,
            {"base_url": api.url},
            dynamic=grant(api),
            context=Context.PULL_REQUEST,
        )
    assert module_of(record).status in (ModuleStatus.SKIPPED, ModuleStatus.NOT_APPLICABLE)
    assert api.seen == []


@POSIX
def test_the_request_budget_stops_the_run_and_is_incomplete(tmp_path: Path, repo: Path) -> None:
    with serve(vulnerable=True) as api:
        record = run(tmp_path, repo, api, max_requests=3)
    module = module_of(record)
    assert module.status is ModuleStatus.INCOMPLETE
    assert len(api.seen) == 3
    assert "request budget of 3 reached" in (module.reason or "")
    assert module.findings, "what was found before the budget ran out is kept"


@POSIX
def test_redirects_are_not_followed(tmp_path: Path, repo: Path) -> None:
    case = {
        "id": "redirect",
        "persona": "alice",
        "method": "GET",
        "path": "/redirect",
        "expect": "allow",
    }
    write_matrix(repo, [case])
    with serve() as elsewhere, serve() as api:
        api.redirect_to = f"{elsewhere.url}/orders/1"
        record = run(tmp_path, repo, api)
    assert elsewhere.seen == []
    assert module_of(record).findings[0].rule_id == "authorization/unexpected-denial"


@POSIX
def test_consecutive_connection_failures_open_the_breaker(tmp_path: Path, repo: Path) -> None:
    class Gone:
        url = "http://127.0.0.1:9"
        authority = "127.0.0.1:9"

    record = run(tmp_path, repo, Gone())  # type: ignore[arg-type]
    module = module_of(record)
    assert module.status is ModuleStatus.INCOMPLETE
    assert "consecutive connection failures" in (module.reason or "")


@POSIX
def test_unsafe_methods_need_an_explicit_opt_in(tmp_path: Path, repo: Path) -> None:
    delete = {
        "id": "bob-deletes",
        "persona": "bob",
        "method": "DELETE",
        "path": "/orders/1",
        "expect": "deny",
    }
    own = {**CASES[1], "id": "bob-reads-own"}
    write_matrix(repo, [own, delete])
    with serve() as api:
        refused = run(tmp_path, repo, api)
        assert module_of(refused).status is ModuleStatus.ERROR and api.seen == []
        allowed = run(tmp_path, repo, api, settings={"allow_unsafe_methods": True})
    assert module_of(allowed).status is ModuleStatus.PASSED
    assert api.deleted == []


@POSIX
def test_cleanup_runs_after_the_case(tmp_path: Path, repo: Path) -> None:
    case = {
        "id": "alice-reads",
        "persona": "alice",
        "method": "GET",
        "path": "/orders/1",
        "expect": "allow",
        "cleanup": {"persona": "admin", "method": "DELETE", "path": "/orders/1"},
    }
    write_matrix(repo, [case])
    with serve() as api:
        record = run(tmp_path, repo, api, settings={"allow_unsafe_methods": True})
    assert module_of(record).status is ModuleStatus.PASSED
    assert api.deleted == [1] and [m for m, _, _ in api.seen] == ["GET", "DELETE"]


@POSIX
def test_a_missing_matrix_is_an_error_not_a_pass(tmp_path: Path, repo: Path) -> None:
    (repo / "sarasec-authorization.json").unlink()
    with serve() as api:
        record = run(tmp_path, repo, api)
    assert module_of(record).status is ModuleStatus.ERROR and api.seen == []


@POSIX
def test_an_empty_matrix_is_incomplete(tmp_path: Path, repo: Path) -> None:
    write_matrix(repo, [])
    with serve() as api:
        record = run(tmp_path, repo, api)
    assert module_of(record).status is ModuleStatus.INCOMPLETE and api.seen == []


def parse(**over: Any) -> Any:
    document = {"version": 1, "personas": PERSONAS, "cases": CASES, **over}
    return authorization_check.parse_matrix(json.dumps(document).encode(), unsafe=False)


@pytest.mark.parametrize(
    "mutate",
    [
        {"version": 2},
        {"extra": 1},
        {"personas": {"x": {"headers": {"Host": "evil"}}}},
        {"personas": {"x": {"headers": {"Authorization": "a\nb"}}}},
        {"personas": {"bad name": {}}},
        {"cases": [{**CASES[0], "id": "dup"}, {**CASES[1], "id": "dup"}]},
        {"cases": [{**CASES[0], "persona": "nobody"}]},
        {"cases": [{**CASES[0], "expect": "maybe"}]},
        {"cases": [{**CASES[0], "kind": "other"}]},
        {"cases": [{**CASES[0], "status": [99]}]},
        {"cases": [{**CASES[0], "status": []}]},
        {"cases": [{**CASES[0], "path": "orders/1"}]},
        {"cases": [{**CASES[0], "path": "/a b"}]},
        {"cases": [{**CASES[0], "method": "TRACE"}]},
        {"cases": [{**CASES[0], "method": "DELETE"}]},
        {"cases": [{**CASES[0], "body": "x" * 20000}]},
        {"cases": [{**CASES[0], "unknown": 1}]},
        {"cases": [CASES[0]] * 201},
    ],
)
def test_a_malformed_matrix_is_rejected(mutate: dict[str, Any]) -> None:
    with pytest.raises(CheckError):
        parse(**mutate)


def test_the_matrix_must_be_utf8_json_and_small() -> None:
    for data in (b"\xff", b"[1]", b"{", b" " * (authorization_check.MAX_MATRIX_BYTES + 1)):
        with pytest.raises(CheckError):
            authorization_check.parse_matrix(data, unsafe=False)


@POSIX
def test_a_persona_that_is_only_ever_denied_leaves_the_run_incomplete(
    tmp_path: Path, repo: Path
) -> None:
    only_denied = {**CASES[2], "path": "/orders/9999"}  # bob, denied; nothing shows he can log in
    write_matrix(repo, [only_denied])
    with serve() as api:
        record = run(tmp_path, repo, api)
    module = module_of(record)
    assert module.status is ModuleStatus.INCOMPLETE
    assert "persona bob" in (module.reason or "")


def test_a_case_without_credentials_is_about_authentication_unless_stated() -> None:
    anonymous = {"id": "a", "method": "GET", "path": "/x", "expect": "deny"}
    bob = {**anonymous, "id": "b", "persona": "bob"}
    _, cases = authorization_check.parse_matrix(
        json.dumps({"version": 1, "personas": PERSONAS, "cases": [anonymous, bob]}).encode(), False
    )
    assert [c.kind for c in cases] == ["authentication", "ownership"]


@POSIX
def test_a_denial_does_not_count_as_a_working_credential(tmp_path: Path, repo: Path) -> None:
    # The allow case is declared to accept 401, so bob's credential is never shown to work.
    lenient = {**CASES[1], "status": [401], "path": "/orders/9999"}
    deny = {**CASES[2], "path": "/orders/9999"}
    write_matrix(repo, [lenient, deny])
    with serve() as api:
        record = run(tmp_path, repo, api)
    module = module_of(record)
    assert module.status is ModuleStatus.INCOMPLETE
    assert "persona bob" in (module.reason or "")


@POSIX
def test_a_cleanup_that_fails_leaves_the_run_incomplete(tmp_path: Path, repo: Path) -> None:
    case = {
        "id": "alice-reads",
        "persona": "alice",
        "method": "GET",
        "path": "/orders/1",
        "expect": "allow",
        "cleanup": {"persona": "anonymous", "method": "DELETE", "path": "/orders/1"},
    }
    write_matrix(repo, [case])
    with serve() as api:
        record = run(tmp_path, repo, api, settings={"allow_unsafe_methods": True})
    module = module_of(record)
    assert module.status is ModuleStatus.INCOMPLETE
    assert "cleanup did not succeed" in (module.reason or "")


@POSIX
def test_a_cleanup_that_answers_404_is_a_failure_unless_the_case_accepts_it(
    tmp_path: Path, repo: Path
) -> None:
    def matrix(**cleanup: Any) -> dict[str, Any]:
        return {
            "id": "alice-reads",
            "persona": "alice",
            "method": "GET",
            "path": "/orders/1",
            "expect": "allow",
            "cleanup": {"persona": "admin", "method": "DELETE", "path": "/orders/9999", **cleanup},
        }

    with serve() as api:
        write_matrix(repo, [matrix()])
        strict = run(tmp_path, repo, api, settings={"allow_unsafe_methods": True})
        write_matrix(repo, [matrix(accept=[404])])
        lenient = run(tmp_path, repo, api, settings={"allow_unsafe_methods": True})
    assert module_of(strict).status is ModuleStatus.INCOMPLETE
    assert module_of(lenient).status is ModuleStatus.PASSED
