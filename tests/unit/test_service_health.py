"""Production planning and Windows execution of the read-only service check."""

from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

import pytest
from api_support import serve
from bundle_support import module_of, registry_with_bundle

from sarasec.config.schema import Manifest
from sarasec.core import executor, planner
from sarasec.core.planner import Context, PlanStatus, build_plan
from sarasec.core.runner import execute_plan
from sarasec.findings.models import ModuleStatus
from sarasec.plugins.adapter import merged_adapters
from sarasec.plugins.registry import PluginRegistry

CHECK = "org.sarasec.security/service_health"


def health_manifest(
    authority: str,
    *,
    network: str = "allowed",
    base_url: str | None = None,
    environment: str = "isolated_test",
) -> Manifest:
    return Manifest.model_validate(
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
                "allowed_hosts": [authority],
                "max_requests": 1,
            },
            "profiles": {"health": [CHECK]},
            "plugin_checks": {
                CHECK: {
                    "mode": "advisory",
                    "settings": {
                        "base_url": base_url or f"http://{authority}",
                        "environment": environment,
                    },
                }
            },
        }
    )


def use_windows_planner(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(planner, "IS_WINDOWS", True)
    monkeypatch.setattr(planner, "egress_support", lambda: executor.egress_support("win32"))


def test_windows_plan_requires_a_release_digest_and_explicit_grant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_windows_planner(monkeypatch)
    registry = registry_with_bundle(tmp_path)
    authority = "127.0.0.1:1234"
    manifest = health_manifest(authority)
    planned = build_plan(manifest, "0" * 64, "health", Context.LOCAL, registry).entries[0]
    assert planned.status is PlanStatus.PLANNED
    assert planned.network_preview is not None
    assert planned.network_preview["requests"] == [f"GET http://{authority}/health"]
    no_grant = health_manifest(authority, network="denied")
    refused = build_plan(no_grant, "0" * 64, "health", Context.LOCAL, registry).entries[0]
    assert refused.status is PlanStatus.BLOCKED_NETWORK
    pr = build_plan(manifest, "0" * 64, "health", Context.PULL_REQUEST, registry).entries[0]
    assert pr.status is PlanStatus.NOT_APPLICABLE

    modified = PluginRegistry(
        tuple(
            replace(plugin, digest="sha256:" + "1" * 64)
            if plugin.plugin_id == "org.sarasec.security"
            else plugin
            for plugin in registry.plugins
        )
    )
    unpinned = build_plan(manifest, "0" * 64, "health", Context.LOCAL, modified).entries[0]
    assert unpinned.status is PlanStatus.BLOCKED_NETWORK


@pytest.mark.parametrize(
    ("authority", "url", "environment", "expected"),
    [
        (
            "127.0.0.1:1234",
            "http://127.0.0.1:1234/path",
            "isolated_test",
            PlanStatus.NOT_CONFIGURED,
        ),
        ("127.0.0.1:1234", "http://127.0.0.1:1235", "isolated_test", PlanStatus.BLOCKED_NETWORK),
        ("127.0.0.1:01234", "http://127.0.0.1:1234", "isolated_test", PlanStatus.PLANNED),
        ("127.0.0.1:1234", "http://127.0.0.1:1234", "staging", PlanStatus.BLOCKED_NETWORK),
        ("127.0.0.1:1234", "http://127.0.0.1:1234?", "isolated_test", PlanStatus.NOT_CONFIGURED),
        ("127.0.0.1:1234", "http://127.0.0.1:1234#", "isolated_test", PlanStatus.NOT_CONFIGURED),
        ("127.0.0.1", "http://127.0.0.1:443", "isolated_test", PlanStatus.BLOCKED_NETWORK),
        ("127.0.0.1", "https://127.0.0.1", "isolated_test", PlanStatus.PLANNED),
    ],
)
def test_service_health_plan_validates_the_exact_scope(
    authority: str,
    url: str,
    environment: str,
    expected: PlanStatus,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    use_windows_planner(monkeypatch)
    manifest = health_manifest(authority, base_url=url, environment=environment)
    plan = build_plan(manifest, "0" * 64, "health", Context.LOCAL, registry_with_bundle(tmp_path))
    assert plan.entries[0].status is expected


@pytest.mark.skipif(sys.platform != "win32", reason="native Windows AppContainer")
def test_windows_runs_the_registered_health_check_in_appcontainer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_windows_planner(monkeypatch)
    registry = registry_with_bundle(tmp_path)
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    with serve() as api:
        manifest = health_manifest(api.authority)
        plan = build_plan(manifest, "0" * 64, "health", Context.LOCAL, registry)
        report = execute_plan(
            plan,
            manifest,
            checkout,
            merged_adapters({}, plan, manifest, registry),
            policy=executor.CommandPolicy(frozenset()),
        )
        module = module_of(report)
        assert module.status is ModuleStatus.PASSED, module.reason
        assert module.coverage is not None and module.coverage.analyzed == 1
        assert api.seen == [("GET", "/health", None)]
