"""Launch a local plan using the shared runner and run store."""

from __future__ import annotations

import threading
from contextlib import ExitStack
from pathlib import Path

from sarasec.config.schema import Manifest
from sarasec.core.adapter import default_adapters
from sarasec.core.executor import CommandPolicy
from sarasec.core.planner import Plan, PlanStatus
from sarasec.core.runner import execute_plan
from sarasec.core.store import Store
from sarasec.findings.models import RunRecord
from sarasec.plugins.adapter import merged_adapters
from sarasec.plugins.registry import PluginRegistry


def run_local_plan(
    plan: Plan,
    manifest: Manifest,
    registry: PluginRegistry,
    store: Store,
    repo: Path,
    cancel: threading.Event,
) -> RunRecord:
    """Execute and persist a local plan, with the same lease lifecycle as the CLI."""
    if not repo.is_dir():
        raise ValueError("Choose an existing repository directory")
    if any(e.network_active and e.status is PlanStatus.PLANNED for e in plan.entries):
        raise ValueError("Network-enabled checks cannot be launched from this screen yet")
    store.recover_interrupted()
    with ExitStack() as leases:

        def on_start(run_id: str, started_at: str) -> None:
            store.begin_run(run_id, plan.target_id, started_at)
            leases.enter_context(store.keep_alive(run_id))

        record = execute_plan(
            plan,
            manifest,
            repo,
            merged_adapters(default_adapters(), plan, manifest, registry),
            policy=CommandPolicy(allowed_binaries=frozenset()),
            cancel=cancel,
            on_start=on_start,
        )
        store.save_run(record)
        return record
