"""When the host grants network to a plugin check, and what the plan says when it does not."""

from __future__ import annotations

from typing import Any

import pytest

from sarasec.config.schema import Manifest
from sarasec.core.netgrant import NetworkGrant, network_grant


def manifest(**over: Any) -> Manifest:
    body: dict[str, Any] = {
        "schema_version": 1,
        "target": {
            "id": "t",
            "repository": "o/r",
            "languages": ["python"],
            "environments": ["isolated_test"],
        },
        "execution": {"network": "allowed"},
        "network_tests": {
            "allowed_environments": ["isolated_test"],
            "allowed_hosts": ["127.0.0.1:8000"],
        },
    }
    body.update(over)
    return Manifest.model_validate(body)


def test_a_complete_manifest_grants_its_environment_and_hosts() -> None:
    grant = network_grant(manifest(), pull_request=False)
    assert isinstance(grant, NetworkGrant)
    assert grant.environments == ("isolated_test",) and grant.hosts == ("127.0.0.1:8000",)
    assert (grant.max_requests, grant.max_duration_seconds, grant.max_concurrency) == (100, 120, 2)


def test_the_grant_serializes_canonically() -> None:
    grant = network_grant(manifest(), pull_request=False)
    assert isinstance(grant, NetworkGrant)
    assert grant.to_json() == grant.to_json() and '"hosts":["127.0.0.1:8000"]' in grant.to_json()


def test_pull_requests_are_never_granted() -> None:
    assert "pull_request" in str(network_grant(manifest(), pull_request=True))


def test_network_must_be_allowed_by_the_execution_setting() -> None:
    assert "denied" in str(
        network_grant(manifest(execution={"network": "denied"}), pull_request=False)
    )


def test_hosts_must_be_named() -> None:
    no_hosts = {"allowed_environments": ["isolated_test"], "allowed_hosts": []}
    assert "allowed_hosts" in str(
        network_grant(manifest(network_tests=no_hosts), pull_request=False)
    )


@pytest.mark.parametrize(
    ("declared", "allowed"),
    [([], ["isolated_test"]), (["staging"], ["isolated_test"]), (["isolated_test"], ["staging"])],
)
def test_the_environment_must_be_declared_by_the_target_and_allowed(
    declared: list[str], allowed: list[str]
) -> None:
    target = {"id": "t", "repository": "o/r", "languages": ["python"], "environments": declared}
    tests = {"allowed_environments": allowed, "allowed_hosts": ["127.0.0.1:8000"]}
    found = network_grant(manifest(target=target, network_tests=tests), pull_request=False)
    assert "environment" in str(found) and not isinstance(found, NetworkGrant)


def test_production_is_not_an_environment_that_can_exist() -> None:
    target = {
        "id": "t",
        "repository": "o/r",
        "languages": ["python"],
        "environments": ["production"],
    }
    with pytest.raises(ValueError):
        manifest(target=target)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("GITHUB_EVENT_NAME", "pull_request"),
        ("GITHUB_EVENT_NAME", "pull_request_target"),
        ("GITHUB_EVENT_NAME", "merge_group"),
        ("CI_MERGE_REQUEST_IID", "7"),
        ("CI_PIPELINE_SOURCE", "merge_request_event"),
        ("CHANGE_ID", "12"),
        ("BITBUCKET_PR_ID", "3"),
        ("CIRCLE_PULL_REQUEST", "https://github.com/example/demo/pull/7"),
        ("CIRCLE_PULL_REQUESTS", "https://github.com/example/demo/pull/7"),
        ("CIRCLE_PR_NUMBER", "7"),
        ("GITHUB_HEAD_REF", "feature"),
        ("GITHUB_REF", "refs/pull/17/merge"),
    ],
)
def test_a_ci_pull_request_job_is_never_granted_even_with_a_local_context(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    assert "pull_request" in str(network_grant(manifest(), pull_request=False))


def test_a_push_job_is_not_mistaken_for_a_pull_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/dev")
    assert not isinstance(network_grant(manifest(), pull_request=False), str)


@pytest.mark.parametrize(
    "environment",
    [
        {"CI": "true"},
        {"CI": "false"},
        {"CI": ""},
        {"GITHUB_ACTIONS": "true"},
        {"GITHUB_EVENT_NAME": "push"},
        {"GITHUB_REF": "refs/heads/dev"},
        {"GITHUB_RUN_ID": "17"},
        {"GITHUB_JOB": "check"},
        {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_run"},
        {"CIRCLECI": "true", "CIRCLE_BRANCH": "dev"},
        {"GITLAB_CI": "true"},
        {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "push", "CIRCLECI": "true"},
    ],
)
def test_ambiguous_ci_jobs_never_receive_network_grants(
    monkeypatch: pytest.MonkeyPatch,
    environment: dict[str, str],
) -> None:
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    assert "CI job context is unknown" in str(network_grant(manifest(), pull_request=False))


def test_a_pr_ref_overrides_a_push_event(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REF", "refs/pull/17/head")
    assert "pull_request" in str(network_grant(manifest(), pull_request=False))


def test_hosts_that_may_be_unreachable_must_be_listed_hosts() -> None:
    body = {
        "allowed_environments": ["isolated_test"],
        "allowed_hosts": ["127.0.0.1:8000"],
        "unreachable_hosts": ["127.0.0.1:9"],
    }
    with pytest.raises(ValueError, match="unreachable_hosts must also be in allowed_hosts"):
        manifest(network_tests=body)
    body["unreachable_hosts"] = ["127.0.0.1:8000"]
    grant = network_grant(manifest(network_tests=body), pull_request=False)
    assert isinstance(grant, NetworkGrant) and grant.unreachable_hosts == ("127.0.0.1:8000",)
