"""Synthetic PostHog metadata only; never contacts PostHog or needs a real API key."""

from __future__ import annotations

import copy
import http.client
import io
import json
import os
import ssl
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import posthog_check
import pytest
from _bundle import Artifact, CheckError
from bundle_support import manifest, module_of, registry_with_bundle, run_key
from typer.testing import CliRunner

from sarasec.cli import signals
from sarasec.cli.app import app
from sarasec.core.planner import Context, PlanError, PlanStatus, build_plan
from sarasec.findings.models import ModuleStatus, RunStatus, VerificationStatus
from sarasec.policy import evaluate

TOKEN = "phx_synthetic_key_never_real_00000"
IDENT = "00000000-0000-4000-8000-000000000001"
RUN = "00000000-0000-4000-8000-000000000002"
NOW = datetime.now(UTC)
runner = CliRunner()


def emission(**extra: Any) -> dict[str, Any]:
    return {
        "id": IDENT,
        "run_id": RUN,
        "severity": "P1",
        "emitted_at": (NOW - timedelta(hours=1)).isoformat(),
        **extra,
    }


def snapshot(**extra: Any) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "project_id": 17,
        "region": "eu",
        "fetched_at": NOW.isoformat(),
        "window_start": (NOW - timedelta(hours=24)).isoformat(),
        "window_end": NOW.isoformat(),
        "limit": 100,
        "capped": False,
        "signals": [emission()],
        **extra,
    }


def artifact(data: Any) -> Artifact:
    return Artifact("reports/posthog.json", json.dumps(data).encode(), "0" * 64)


def parse(data: Any, *, now: datetime = NOW) -> tuple[list[dict[str, Any]], bool]:
    return posthog_check.parse_snapshot(artifact(data), 17, "eu", 24, now=now)


def fake_fetch(monkeypatch: pytest.MonkeyPatch, data: Any) -> list[tuple[str, str, str]]:
    calls: list[tuple[str, str, str]] = []

    def get(host: str, path: str, token: str) -> bytes:
        calls.append((host, path, token))
        return data if isinstance(data, bytes) else json.dumps(data).encode()

    monkeypatch.setenv("SARASEC_POSTHOG_API_KEY", TOKEN)
    monkeypatch.setattr(signals, "_get", get)
    return calls


def test_fetch_projects_only_minimal_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_fetch(
        monkeypatch,
        [
            emission(
                description="private customer text " + TOKEN,
                tags=["private@example.com"],
                source_id="user-123",
                finding_id="private-identifier",
                replay={"raw": "private"},
            )
        ],
    )
    result = runner.invoke(app, ["signals", "posthog", "--project-id", "17", "--region", "eu"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    ((host, path, token),) = calls
    assert host == "eu.posthog.com" and token == TOKEN
    assert urlsplit(path).path == "/api/projects/17/signals/scout/runs/emissions/recent/"
    params = parse_qs(urlsplit(path).query)
    assert set(params) == {"date_from", "date_to", "limit"} and params["limit"] == ["100"]
    assert data["signals"] == [emission()]
    assert TOKEN not in result.output and "private" not in result.output
    findings, capped = parse(data, now=datetime.now(UTC))
    assert not capped and findings[0]["category"] == "runtime_signal"
    assert RUN in findings[0]["remediation_guidance"]


@pytest.mark.parametrize(
    ("args", "host", "route", "key_env", "scope"),
    [
        (
            ["posthog", "--region", "eu", "--lookback-hours", "6", "--max-signals", "12"],
            "eu.posthog.com",
            "signals/scout/runs/emissions/recent/",
            "SARASEC_POSTHOG_API_KEY",
            "signal_scout:read",
        ),
        (
            ["posthog-errors", "--region", "us", "--max-issues", "12"],
            "us.posthog.com",
            "error_tracking/issues/",
            "SARASEC_POSTHOG_ERROR_KEY",
            "error_tracking:read",
        ),
        (
            [
                "posthog-errors",
                "--self-hosted-origin",
                "https://posthog.example:8443",
                "--max-issues",
                "12",
            ],
            "posthog.example:8443",
            "error_tracking/issues/",
            "SARASEC_POSTHOG_SELF_HOSTED_ERROR_KEY",
            "error_tracking:read",
        ),
    ],
)
def test_request_preview_is_available_without_credentials_or_network(
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    host: str,
    route: str,
    key_env: str,
    scope: str,
) -> None:
    calls = fake_fetch(monkeypatch, [])
    monkeypatch.delenv(key_env, raising=False)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")

    result = runner.invoke(app, ["signals", *args, "--project-id", "17", "--preview"])
    assert result.exit_code == 0, result.output
    assert not calls and TOKEN not in result.output
    preview = json.loads(result.stdout)
    assert preview["kind"] == "posthog_request_preview" and preview["method"] == "GET"
    assert preview["credential_env"] == key_env and preview["required_scope"] == scope
    assert preview["max_response_bytes"] == signals.MAX_BYTES
    assert preview["fetch_blocked_reason"]
    url = urlsplit(preview["url"])
    assert (url.scheme, url.netloc, url.path) == ("https", host, f"/api/projects/17/{route}")
    query = parse_qs(url.query)
    if args[0] == "posthog":
        assert query.pop("limit") == ["12"]
        assert set(query) == {"date_from", "date_to"}
        start = datetime.fromisoformat(query["date_from"][0])
        end = datetime.fromisoformat(query["date_to"][0])
        assert end - start == timedelta(hours=6)
    else:
        assert query == {"limit": ["12"], "offset": ["0"]}


def test_error_tracking_fetch_keeps_only_issue_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    private = "private customer text " + TOKEN
    calls = fake_fetch(
        monkeypatch,
        {
            "next": "https://example.invalid/" + private,
            "results": [
                {
                    "id": IDENT,
                    "status": "active",
                    "first_seen": (NOW - timedelta(days=10)).isoformat(),
                    "description": private,
                    "stacktrace": {"file": private},
                },
                {"id": RUN, "status": private, "first_seen": None},
            ],
        },
    )
    args = ["signals", "posthog-errors", "--project-id", "17", "--region", "eu"]
    with monkeypatch.context() as isolated:
        isolated.delenv("SARASEC_POSTHOG_ERROR_KEY", raising=False)
        result = runner.invoke(app, args)
        assert result.exit_code == 3 and not calls
    monkeypatch.setenv("SARASEC_POSTHOG_ERROR_KEY", TOKEN)
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert TOKEN not in result.output and "private" not in result.output
    ((host, path, token),) = calls
    assert host == "eu.posthog.com" and token == TOKEN
    assert urlsplit(path).path == "/api/projects/17/error_tracking/issues/"
    assert parse_qs(urlsplit(path).query) == {"limit": ["100"], "offset": ["0"]}
    data = json.loads(result.stdout)
    assert data["kind"] == "error_tracking"
    assert data["issues"] == [
        {"id": IDENT, "status": "active", "first_seen": (NOW - timedelta(days=10)).isoformat()},
        {"id": RUN, "status": "unknown", "first_seen": None},
    ]
    findings, capped = parse(data, now=datetime.now(UTC))
    assert capped and len(findings) == 2
    assert all(finding["category"] == "runtime_signal" for finding in findings)
    assert (
        "https://eu.posthog.com/api/projects/17/error_tracking/issues/"
        in (findings[0]["remediation_guidance"])
    )
    data["issues"][0]["description"] = private
    with pytest.raises(CheckError, match="unexpected issue fields"):
        parse(data, now=datetime.now(UTC))


def test_self_hosted_error_fetch_and_origin_binding(monkeypatch: pytest.MonkeyPatch) -> None:
    origin = "https://posthog.internal.example:8443"
    calls = fake_fetch(
        monkeypatch,
        {"next": None, "results": [{"id": IDENT, "status": "active", "first_seen": None}]},
    )
    monkeypatch.setenv("SARASEC_POSTHOG_ERROR_KEY", TOKEN)
    monkeypatch.delenv("SARASEC_POSTHOG_SELF_HOSTED_ERROR_KEY", raising=False)
    args = ["signals", "posthog-errors", "--project-id", "17", "--self-hosted-origin", origin]
    result = runner.invoke(app, args)
    assert result.exit_code == 3 and not calls

    dedicated = "phx_synthetic_self_hosted_00000"
    monkeypatch.setenv("SARASEC_POSTHOG_SELF_HOSTED_ERROR_KEY", dedicated)
    assert runner.invoke(app, [*args, "--region", "eu"]).exit_code == 3
    assert runner.invoke(app, [*args[:-1], origin + "/unexpected"]).exit_code == 3
    rejected = runner.invoke(app, [*args[:-1], f"https://{TOKEN}@posthog.example", "--preview"])
    assert rejected.exit_code == 3 and TOKEN not in rejected.output
    assert not calls

    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    ((host, path, token),) = calls
    assert host == "posthog.internal.example:8443" and token == dedicated
    assert urlsplit(path).path == "/api/projects/17/error_tracking/issues/"
    assert dedicated not in result.output and TOKEN not in result.output
    data = json.loads(result.stdout)
    assert data["region"] == "self_hosted" and data["origin"] == origin
    findings, capped = posthog_check.parse_snapshot(
        artifact(data), 17, "self_hosted", 24, origin=origin
    )
    assert not capped and findings[0]["remediation_guidance"].startswith(
        f"Review the issue in PostHog: {origin}/api/projects/17/"
    )
    with pytest.raises(CheckError, match="different origin"):
        posthog_check.parse_snapshot(
            artifact(data), 17, "self_hosted", 24, origin="https://other.internal.example"
        )
    with pytest.raises(CheckError, match="different project"):
        posthog_check.parse_snapshot(artifact(data), 18, "self_hosted", 24, origin=origin)


def test_self_hosted_ipv6_spellings_share_the_same_origin(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_fetch(
        monkeypatch,
        {"next": None, "results": [{"id": IDENT, "status": "active", "first_seen": None}]},
    )
    monkeypatch.setenv("SARASEC_POSTHOG_SELF_HOSTED_ERROR_KEY", TOKEN)
    expanded = "https://[0:0:0:0:0:0:0:1]"
    compact = "https://[::1]"
    data = signals.fetch_posthog_errors(17, None, 100, self_hosted_origin=expanded)
    assert data["origin"] == "https://[::1]:443" and calls[0][0] == "[::1]:443"
    expanded_results = posthog_check.parse_snapshot(
        artifact(data), 17, "self_hosted", 24, origin=expanded
    )
    assert expanded_results == posthog_check.parse_snapshot(
        artifact(data), 17, "self_hosted", 24, origin=compact
    )
    with pytest.raises(CheckError, match="requires region self_hosted"):
        posthog_check.run(
            {"project_id": 17, "snapshot": "missing.json", "region": "us", "origin": compact}
        )


@pytest.mark.parametrize("rows", [[], [emission()]])
def test_empty_and_capped_fetches_are_explicit(
    monkeypatch: pytest.MonkeyPatch, rows: list[Any]
) -> None:
    fake_fetch(monkeypatch, rows)
    data = signals.fetch_posthog(17, signals.Region.EU, 24, 1)
    assert data["capped"] is bool(rows)
    assert parse(data, now=datetime.now(UTC))[1] is bool(rows)


def test_classified_and_unclassified_emissions_survive_together(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unknown_id = "00000000-0000-4000-8000-000000000003"
    fake_fetch(monkeypatch, [emission(), emission(id=unknown_id, severity=None)])
    data = signals.fetch_posthog(17, signals.Region.EU, 24, 100)
    findings, capped = parse(data, now=datetime.now(UTC))
    assert not capped and len(findings) == 2
    assert findings[0]["severity"] == "high" and findings[1]["severity"] == "info"
    assert "priority not supplied" in findings[1]["message"]
    assert data["signals"][1]["severity"] is None


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b'[{"description":"' + TOKEN.encode() + b'"}]',
        {},
        {"results": []},
        [emission(severity="INVALID")],
        [emission(run_id=TOKEN)],
        [emission(emitted_at="no date")],
        [emission(emitted_at="2020-01-01T00:00:00Z")],
        [emission(), emission()],
        [emission(emitted_at="0001-01-01T00:00:00+23:00")],
        pytest.param(b"[" * 2000, id="deeply-nested-json"),
        pytest.param(b"x" * (signals.MAX_BYTES + 1), id="response-over-1-mib"),
    ],
)
def test_bad_fetches_emit_no_snapshot_or_raw_text(
    monkeypatch: pytest.MonkeyPatch, raw: Any
) -> None:
    fake_fetch(monkeypatch, raw)
    result = runner.invoke(app, ["signals", "posthog", "--project-id", "17", "--region", "eu"])
    assert result.exit_code == 3, result.output
    assert result.stdout == "" and TOKEN not in result.output


@pytest.mark.parametrize(
    "marker",
    [
        "GITHUB_EVENT_NAME",
        "CI_MERGE_REQUEST_IID",
        "CHANGE_ID",
        "BITBUCKET_PR_ID",
        "CIRCLE_PULL_REQUEST",
        "CIRCLE_PULL_REQUESTS",
        "CIRCLE_PR_NUMBER",
    ],
)
def test_pr_jobs_never_receive_credentials(monkeypatch: pytest.MonkeyPatch, marker: str) -> None:
    calls = fake_fetch(monkeypatch, [])
    monkeypatch.setenv(marker, "pull_request_target" if marker == "GITHUB_EVENT_NAME" else "1")
    result = runner.invoke(app, ["signals", "posthog", "--project-id", "17", "--region", "eu"])
    assert result.exit_code == 3 and "pull request" in result.output and not calls


@pytest.mark.parametrize(
    "environment",
    [
        {"CI": "true"},
        {"CIRCLECI": "true"},
        {"CIRCLECI": "true", "CIRCLE_PULL_REQUEST": ""},
        {"GITHUB_ACTIONS": "true"},
        {"GITHUB_EVENT_NAME": "push"},
        {"GITHUB_REF": "refs/heads/dev"},
        {"GITHUB_RUN_ID": "17"},
        {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_run"},
        {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "push", "CIRCLECI": "true"},
    ],
)
def test_unknown_ci_context_refuses_fetch_before_token_validation(
    monkeypatch: pytest.MonkeyPatch,
    environment: dict[str, str],
) -> None:
    calls = fake_fetch(monkeypatch, [])
    monkeypatch.delenv("SARASEC_POSTHOG_API_KEY")
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    result = runner.invoke(app, ["signals", "posthog", "--project-id", "17", "--region", "eu"])
    assert result.exit_code == 3 and "CI job context is unknown" in result.output
    assert not result.stdout and not calls


@pytest.mark.parametrize("event", ["push", "schedule", "workflow_dispatch"])
def test_known_non_pr_github_jobs_can_fetch(monkeypatch: pytest.MonkeyPatch, event: str) -> None:
    calls = fake_fetch(monkeypatch, [])
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    assert signals.fetch_posthog(17, signals.Region.EU, 24, 100)["signals"] == []
    assert len(calls) == 1


def test_circle_pr_marker_overrides_a_non_pr_github_event(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_fetch(monkeypatch, [])
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("CIRCLE_PULL_REQUEST", "https://github.com/example/demo/pull/7")
    with pytest.raises(signals.FetchError, match="pull request"):
        signals.fetch_posthog(17, signals.Region.EU, 24, 100)
    assert not calls


@pytest.mark.parametrize("event", [None, "push"])
@pytest.mark.parametrize("ref", ["refs/pull/17/merge", "refs/pull/17/head"])
def test_pr_refs_refuse_fetch_with_partial_or_conflicting_metadata(
    monkeypatch: pytest.MonkeyPatch,
    event: str | None,
    ref: str,
) -> None:
    calls = fake_fetch(monkeypatch, [])
    monkeypatch.setenv("GITHUB_REF", ref)
    if event is not None:
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    with pytest.raises(signals.FetchError, match="pull request"):
        signals.fetch_posthog(17, signals.Region.EU, 24, 100)
    assert not calls


@pytest.mark.parametrize("token", ["", "bad\r\nheader", "short", "x" * 513])
def test_missing_or_unsafe_credentials_fail_before_fetch(
    monkeypatch: pytest.MonkeyPatch, token: str
) -> None:
    calls = fake_fetch(monkeypatch, [])
    monkeypatch.setenv("SARASEC_POSTHOG_API_KEY", token)
    with pytest.raises(signals.FetchError, match="SARASEC_POSTHOG_API_KEY"):
        signals.fetch_posthog(17, signals.Region.US, 24, 100)
    assert not calls


@pytest.mark.parametrize(
    "args",
    [
        ["--region", "https://evil.example"],
        ["--project-id", "0"],
        ["--lookback-hours", "169"],
        ["--max-signals", "201"],
        ["--max-signals", "0"],
    ],
)
def test_cli_bounds_and_fixed_cloud_regions(
    monkeypatch: pytest.MonkeyPatch, args: list[str]
) -> None:
    calls = fake_fetch(monkeypatch, [])
    result = runner.invoke(
        app, ["signals", "posthog", "--project-id", "17", "--region", "us", *args]
    )
    assert result.exit_code == 2 and not calls


class Response:
    def __init__(
        self, body: bytes = b"[]", status: int = 200, headers: dict[str, str] | None = None
    ) -> None:
        self.body, self.status, self.headers = body, status, headers or {}
        self.closed = False

    def isclosed(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    def getheader(self, name: str, default: str | None = None) -> str | None:
        return self.headers.get(name, default)

    def read1(self, amount: int) -> bytes:
        out, self.body = self.body[:amount], self.body[amount:]
        if not self.body:
            self.close()
        return out


class Socket:
    def makefile(self, mode: str, buffering: int) -> io.BytesIO:
        return io.BytesIO()

    def settimeout(self, timeout: float) -> None:
        pass

    def shutdown(self, how: int) -> None:
        pass


class Connection:
    def __init__(self, response: Response) -> None:
        self.response = response
        self.sock = Socket()
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.closed = False

    def request(self, method: str, path: str, *, headers: dict[str, str]) -> None:
        self.requests.append((method, path, headers))

    def getresponse(self) -> Response:
        return self.response

    def close(self) -> None:
        self.closed = True


def transport(monkeypatch: pytest.MonkeyPatch, response: Response) -> Connection:
    conn = Connection(response)

    def factory(host: str, *, timeout: float, context: ssl.SSLContext) -> Connection:
        assert host == "eu.posthog.com" and timeout == signals.TIMEOUT
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
        return conn

    monkeypatch.setattr(http.client, "HTTPSConnection", factory)
    return conn


def test_transport_uses_one_get_with_no_body_and_closes(monkeypatch: pytest.MonkeyPatch) -> None:
    conn = transport(monkeypatch, Response(headers={"Content-Length": "2"}))
    monkeypatch.setenv("HTTPS_PROXY", "https://must-not-use.invalid")
    assert signals._get("eu.posthog.com", "/fixed", TOKEN) == b"[]"
    assert conn.requests == [
        (
            "GET",
            "/fixed",
            {
                "Authorization": f"Bearer {TOKEN}",
                "Accept": "application/json",
                "Accept-Encoding": "identity",
            },
        )
    ]
    assert conn.closed


@pytest.mark.parametrize(
    "response",
    [
        Response(status=301),
        Response(status=401),
        Response(status=403),
        Response(status=429),
        Response(status=500),
        Response(headers={"Content-Encoding": "gzip"}),
        Response(headers={"Content-Length": "99999999"}),
        Response(headers={"Content-Length": "3"}),
        Response(headers={"Content-Length": "invalid " + TOKEN}),
        Response(b"x" * (signals.MAX_BYTES + 1)),
    ],
)
def test_transport_refuses_redirects_errors_encoding_truncation_and_size(
    monkeypatch: pytest.MonkeyPatch,
    response: Response,
) -> None:
    conn = transport(monkeypatch, copy.copy(response))
    with pytest.raises(signals.FetchError) as exc:
        signals._get("eu.posthog.com", "/fixed", TOKEN)
    assert TOKEN not in str(exc.value) and conn.closed and len(conn.requests) == 1


@pytest.mark.parametrize("exc", [OSError(TOKEN), http.client.IncompleteRead(TOKEN.encode())])
def test_network_exceptions_are_sanitized(monkeypatch: pytest.MonkeyPatch, exc: Exception) -> None:
    conn = transport(monkeypatch, Response())

    def fail() -> Response:
        raise exc

    monkeypatch.setattr(conn, "getresponse", fail)
    with pytest.raises(signals.FetchError) as got:
        signals._get("eu.posthog.com", "/fixed", TOKEN)
    assert TOKEN not in str(got.value) and conn.closed


def test_expired_body_deadline_closes_without_reading(monkeypatch: pytest.MonkeyPatch) -> None:
    conn = transport(monkeypatch, Response())
    ticks = iter([0.0, signals.TIMEOUT + 1])
    monkeypatch.setattr("sarasec.cli.signals.time.monotonic", lambda: next(ticks))
    with pytest.raises(signals.FetchError, match="time limit"):
        signals._get("eu.posthog.com", "/fixed", TOKEN)
    assert conn.closed and conn.response.body == b"[]"


@pytest.mark.parametrize(
    "data",
    [
        [],
        snapshot(schema_version=True),
        snapshot(project_id=True),
        snapshot(project_id=18),
        snapshot(region="us"),
        snapshot(limit=True),
        snapshot(limit=201),
        snapshot(capped=True),
        snapshot(description=TOKEN),
        snapshot(signals=[emission(description=TOKEN)]),
        snapshot(signals=[emission(id=TOKEN)]),
        snapshot(signals=[emission(severity=[])]),
        snapshot(signals=[emission(), emission()]),
        snapshot(fetched_at="2020-01-01T00:00:00Z"),
        snapshot(window_start=NOW.isoformat()),
        snapshot(window_end=(NOW - timedelta(hours=25)).isoformat()),
        snapshot(fetched_at=(NOW + timedelta(hours=1)).isoformat()),
        snapshot(window_start=(NOW - timedelta(hours=169)).isoformat()),
        snapshot(signals=[emission(emitted_at=NOW.isoformat())]),
        snapshot(window_start="0001-01-01T00:00:00+23:00"),
    ],
)
def test_snapshot_validation_rejects_bad_or_extra_data_without_echoing_it(data: Any) -> None:
    with pytest.raises(CheckError) as exc:
        parse(data)
    assert TOKEN not in str(exc.value)


def test_changing_fetch_time_cannot_refresh_an_old_window() -> None:
    data = snapshot(
        window_start=(NOW - timedelta(hours=48)).isoformat(),
        window_end=(NOW - timedelta(hours=25)).isoformat(),
        signals=[],
    )
    with pytest.raises(CheckError, match="stale"):
        parse(data)


@pytest.mark.skipif(
    sys.platform == "win32" and not os.environ.get("SARASEC_WINDOWS_PROBE"),
    reason="requires the Windows CI sandbox fixture",
)
@pytest.mark.parametrize(
    "rows,capped,status",
    [
        ([emission()], False, ModuleStatus.FINDINGS),
        ([], False, ModuleStatus.PASSED),
        ([emission()], True, ModuleStatus.INCOMPLETE),
    ],
)
def test_offline_advisory_findings_and_empty_windows_through_host(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    rows: list[dict[str, Any]],
    capped: bool,
    status: ModuleStatus,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    data = snapshot(signals=rows, capped=capped, limit=1 if capped else 100)
    (repo / "posthog.json").write_text(json.dumps(data))
    monkeypatch.delenv("SARASEC_POSTHOG_API_KEY", raising=False)
    settings = {"project_id": 17, "region": "eu", "snapshot": "posthog.json"}
    record = run_key(
        tmp_path,
        repo,
        "signals.posthog",
        settings,
        mode="advisory",
        sandbox=sys.platform == "win32",
        context=Context.PULL_REQUEST,
    )
    module = module_of(record)
    assert module.status is status, module
    assert module.mode == "advisory" and "posthog-snapshot" in record.scanner_versions
    for found in module.findings:
        assert found.category == "runtime_signal" and found.span is None
        assert found.verification_status is VerificationStatus.UNVERIFIED
        assert found.provenance[0]["source_diagnostic_id"] == IDENT
        assert found.path == "posthog.json"
    evaluated = evaluate(record, manifest("signals.posthog", settings, mode="advisory"))
    assert evaluated.verdict and not evaluated.verdict.blocking
    assert evaluated.status is RunStatus.INCOMPLETE  # PR gates require deterministic evidence.
    assert evaluated.modules[0].status is status


@pytest.mark.parametrize("capped", [False, True])
def test_error_tracking_page_ingests_as_offline_advisory(tmp_path: Path, capped: bool) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    data = {
        "schema_version": 1,
        "kind": "error_tracking",
        "project_id": 17,
        "region": "eu",
        "fetched_at": NOW.isoformat(),
        "limit": 100,
        "capped": capped,
        "issues": [{"id": IDENT, "status": "active", "first_seen": None}],
    }
    (repo / "posthog.json").write_text(json.dumps(data), encoding="utf-8")
    settings = {"project_id": 17, "region": "eu", "snapshot": "posthog.json"}
    record = run_key(
        tmp_path,
        repo,
        "signals.posthog",
        settings,
        mode="advisory",
        sandbox=sys.platform == "win32",
        context=Context.PULL_REQUEST,
    )
    module = module_of(record)
    assert module.status is (ModuleStatus.INCOMPLETE if capped else ModuleStatus.FINDINGS)
    assert module.findings[0].rule_id == "posthog.error_tracking_issue"
    if capped:
        assert module.note and "more error tracking issues" in module.note
    evaluated = evaluate(record, manifest("signals.posthog", settings, mode="advisory"))
    assert evaluated.verdict and not evaluated.verdict.blocking
    assert evaluated.status is RunStatus.INCOMPLETE
    assert evaluated.modules[0].status is module.status


def test_snapshot_rejects_duplicate_json_members() -> None:
    raw = b'{"issues":[{"status":"unexpected text","status":"active"}]}'
    with pytest.raises(CheckError, match="duplicate JSON fields") as error:
        posthog_check.parse_snapshot(Artifact("posthog.json", raw, "0" * 64), 17, "eu", 24)
    assert "unexpected text" not in str(error.value)


def test_alias_is_offline_in_pr_plans_and_cannot_gate(tmp_path: Path) -> None:
    registry = registry_with_bundle(tmp_path)
    config = manifest("signals.posthog", mode="advisory")
    plan = build_plan(config, "0" * 64, "p", Context.PULL_REQUEST, registry)
    assert plan.entries[0].status is PlanStatus.PLANNED
    assert not plan.entries[0].network_active
    with pytest.raises(PlanError, match="not allowed"):
        build_plan(manifest("signals.posthog", mode="gate"), "0" * 64, "p", Context.LOCAL, registry)


def test_missing_snapshot_is_incomplete_and_globs_are_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    config = {"project_id": 17, "region": "eu", "snapshot": "missing.json", "max_age_hours": 24}
    assert posthog_check.run(config).analyzed == 0
    assert posthog_check.run({**config, "snapshot": ""}).analyzed == 0
    with pytest.raises(CheckError, match="literal"):
        posthog_check.run({**config, "snapshot": "*.json"})


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need POSIX")
def test_snapshot_cannot_escape_through_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "outside.json").write_text(json.dumps(snapshot()))
    (repo / "posthog.json").symlink_to(tmp_path / "outside.json")
    monkeypatch.chdir(repo)
    with pytest.raises(CheckError, match="symbolic link"):
        posthog_check.run({"project_id": 17, "snapshot": "posthog.json"})
