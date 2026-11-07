from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from sarasec.config.loader import load_manifest
from sarasec.core.planner import Context, PlanError, PlanStatus, build_plan


def plan_for(path: Path, profile: str | None = None, context: Context = Context.LOCAL):  # type: ignore[no-untyped-def]
    loaded = load_manifest(path)
    return build_plan(loaded.manifest, loaded.digest, profile, context)


def test_identical_inputs_serialize_identically(demo_manifest: Path) -> None:
    assert plan_for(demo_manifest).to_json() == plan_for(demo_manifest).to_json()


def test_default_profile_and_module_order(demo_manifest: Path) -> None:
    p = plan_for(demo_manifest)
    assert p.profile == "standard"
    assert p.entries[0].key == "quality.ruff"
    sast = next(e for e in p.entries if e.key == "security.sast")
    assert sast.mode == "gate" and sast.mode_source == "manifest"
    ruff = p.entries[0]
    assert ruff.mode_source == "default"


def test_custom_profile(demo_manifest: Path) -> None:
    p = plan_for(demo_manifest, "pre-commit")
    assert [e.key for e in p.entries] == ["quality.ruff", "security.secrets"]


def test_unknown_profile(demo_manifest: Path) -> None:
    with pytest.raises(PlanError):
        plan_for(demo_manifest, "nope")


def test_deep_profile_never_silently_enables_network_modules(demo_manifest: Path) -> None:
    p = plan_for(demo_manifest, "deep", Context.MANUAL)
    for e in p.entries:
        if e.network_active:
            assert e.status in (PlanStatus.DISABLED, PlanStatus.BLOCKED_NETWORK)
            assert e.status is not PlanStatus.PLANNED


def test_network_module_blocked_when_network_denied(tmp_path: Path) -> None:
    path = tmp_path / "m.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "target": {"id": "t1", "repository": "o/r", "languages": ["python"]},
                "checks": {"security": {"dast": {"mode": "audit"}}},
            }
        ),
        encoding="utf-8",
    )
    dast = next(e for e in plan_for(path, "deep").entries if e.key == "security.dast")
    assert dast.status is PlanStatus.BLOCKED_NETWORK


def test_ingest_off_marks_artifact_modules_not_configured(tmp_path: Path) -> None:
    path = tmp_path / "m.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "target": {"id": "t1", "repository": "o/r", "languages": ["python"]},
                "integrations": {"ci_artifact_ingest": {"mode": "off"}},
            }
        ),
        encoding="utf-8",
    )
    entries = {e.key: e for e in plan_for(path).entries}
    assert entries["quality.tests"].status is PlanStatus.NOT_CONFIGURED
    assert entries["quality.coverage"].status is PlanStatus.NOT_CONFIGURED
    assert entries["quality.ruff"].status is PlanStatus.PLANNED


def test_plan_digest_changes_with_manifest(tmp_path: Path, demo_manifest: Path) -> None:
    other = tmp_path / "o.yaml"
    other.write_text(
        demo_manifest.read_text().replace("mode: gate", "mode: audit"), encoding="utf-8"
    )
    assert plan_for(demo_manifest).digest != plan_for(other).digest
