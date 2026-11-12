"""Run launcher delegates to the shared runner and persists truthful results."""

import threading
from pathlib import Path

import pytest

from sarasec.config.loader import load_manifest
from sarasec.core.planner import Context, build_plan
from sarasec.core.store import Store
from sarasec.findings.models import RunStatus
from sarasec.plugins.registry import PluginRegistry
from sarasec.tui.run import run_local_plan


def test_local_run_persists_incomplete_result_without_adapters(tmp_path: Path) -> None:
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    record = run_local_plan(
        plan, loaded.manifest, PluginRegistry(), store, tmp_path, threading.Event()
    )
    assert record.status is RunStatus.INCOMPLETE
    stored = store.get_run(record.run_id)
    assert stored is not None and stored.report_digest == record.report_digest


def test_local_run_rejects_missing_repository_before_creating_a_run(tmp_path: Path) -> None:
    loaded = load_manifest(Path("examples/targets/demo/sarasec.yaml"))
    plan = build_plan(loaded.manifest, loaded.digest, "standard", Context.LOCAL)
    store = Store(tmp_path / "state")
    with pytest.raises(ValueError, match="existing repository"):
        run_local_plan(
            plan, loaded.manifest, PluginRegistry(), store, tmp_path / "missing", threading.Event()
        )
    assert not store.path.exists()
