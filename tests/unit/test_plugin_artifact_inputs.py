"""Plugin checks that read CI artifacts follow integrations.ci_artifact_ingest like built-ins."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from sarasec.config.schema import Manifest
from sarasec.core.executor import CommandPolicy
from sarasec.core.planner import Context, PlanStatus, build_plan
from sarasec.core.runner import execute_plan
from sarasec.core.store import Store
from sarasec.findings.models import ModuleStatus
from sarasec.plugins.adapter import merged_adapters
from sarasec.plugins.package import package_digest
from sarasec.plugins.registry import PluginRegistry, load_registry, register_package

PLUGIN = "org.example.reports"
CHECK = f"{PLUGIN}/ingest"
POLICY = CommandPolicy(frozenset(), sandbox=False)

SCRIPT = """
import json, os
print(json.dumps({"protocol": 1, "check": os.environ["SARASEC_CHECK_ID"], "findings": [],
                  "coverage": {"analyzed": 0, "detail": "no report configured"}}))
"""


def make_plugin(root: Path, *, inputs: list[str]) -> Path:
    root.mkdir(parents=True)
    (root / "check.py").write_text(SCRIPT)
    descriptor: dict[str, Any] = {
        "schema_version": 1,
        "plugin_id": PLUGIN,
        "plugin_version": "1.0.0",
        "host_api": {"major": 1, "min_minor": 1},
        "title": "Synthetic report reader",
        "publisher": "Example Org (synthetic)",
        "documentation": "https://example.org/reports",
        "license": "MIT",
        "checks": [
            {
                "id": "ingest",
                "title": "Ingest",
                "category": "quality",
                "kind": "deterministic",
                "contexts": ["local"],
                "modes": ["off", "audit"],
                "default_mode": "audit",
                "inputs": inputs,
                "entrypoint": {"script": "check.py"},
                "aliases": ["quality.tests"],
            }
        ],
    }
    (root / "sarasec-plugin.yaml").write_text(yaml.safe_dump(descriptor, sort_keys=False))
    return root


def manifest(ingest: str) -> Manifest:
    return Manifest.model_validate(
        {
            "schema_version": 1,
            "target": {"id": "demo", "repository": "example-org/demo", "languages": ["python"]},
            "profiles": {"p": [CHECK], "alias": ["quality.tests"]},
            "integrations": {"ci_artifact_ingest": {"mode": ingest}},
        }
    )


def registry_for(tmp_path: Path, inputs: list[str]) -> PluginRegistry:
    store = Store(tmp_path / "store")
    pkg = make_plugin(tmp_path / "pkg", inputs=inputs)
    register_package(store, pkg, package_digest(pkg))
    return load_registry(store)


def test_artifact_check_is_not_configured_when_ingestion_is_off(tmp_path: Path) -> None:
    registry = registry_for(tmp_path, ["ci_artifacts"])
    for profile in ("p", "alias"):
        plan = build_plan(manifest("off"), "0" * 64, profile, Context.LOCAL, registry)
        entry = plan.entries[0]
        assert entry.status is PlanStatus.NOT_CONFIGURED
        assert entry.reason == "integrations.ci_artifact_ingest is off"
        assert entry.plugin is not None, "provenance is kept for a check that did not run"


def test_artifact_check_is_planned_when_ingestion_is_on(tmp_path: Path) -> None:
    registry = registry_for(tmp_path, ["ci_artifacts"])
    plan = build_plan(manifest("on"), "0" * 64, "p", Context.LOCAL, registry)
    assert plan.entries[0].status is PlanStatus.PLANNED


def test_check_without_artifact_input_ignores_the_switch(tmp_path: Path) -> None:
    registry = registry_for(tmp_path, ["source"])
    plan = build_plan(manifest("off"), "0" * 64, "p", Context.LOCAL, registry)
    assert plan.entries[0].status is PlanStatus.PLANNED


def test_not_configured_is_incomplete_and_never_runs(tmp_path: Path) -> None:
    registry = registry_for(tmp_path, ["ci_artifacts"])
    m = manifest("off")
    plan = build_plan(m, "0" * 64, "alias", Context.LOCAL, registry)
    repo = tmp_path / "repo"
    repo.mkdir()
    record = execute_plan(plan, m, repo, merged_adapters({}, plan, m, registry), policy=POLICY)
    module = record.modules[0]
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason == "integrations.ci_artifact_ingest is off"


def test_zero_coverage_reason_carries_the_plugin_detail(tmp_path: Path) -> None:
    registry = registry_for(tmp_path, ["ci_artifacts"])
    m = manifest("on")
    plan = build_plan(m, "0" * 64, "p", Context.LOCAL, registry)
    repo = tmp_path / "repo"
    repo.mkdir()
    record = execute_plan(plan, m, repo, merged_adapters({}, plan, m, registry), policy=POLICY)
    module = record.modules[0]
    assert module.status is ModuleStatus.INCOMPLETE
    assert module.reason is not None and "no report configured" in module.reason
    assert "not a pass" in module.reason
