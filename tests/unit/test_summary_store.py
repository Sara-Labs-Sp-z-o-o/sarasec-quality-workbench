from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from policy_support import record, sealed

from sarasec.remote.store import ProjectScope, SummaryCapacity, SummaryConflict, SummaryStore
from sarasec.remote.summary import RunSummary, summarize

SCOPE = ProjectScope("t1", "o/r")


def summary(run_id: str = "a" * 32, repository: str = SCOPE.repository) -> RunSummary:
    return summarize(
        sealed(record(head=None, repository=repository).model_copy(update={"run_id": run_id}))
    )


def test_retries_keep_expiry_and_expired_rows_are_pruned(tmp_path: Path) -> None:
    now = 100.0
    store = SummaryStore(tmp_path, retention_seconds=10, max_per_project=1, clock=lambda: now)
    artifact = summary()
    assert store.put(SCOPE, artifact)
    now = 109
    assert not store.put(SCOPE, artifact)
    assert store.get(SCOPE, artifact.run_id) == artifact
    payload = artifact.model_dump_json().encode()
    assert payload in store.path.read_bytes()
    now = 110
    assert store.get(SCOPE, artifact.run_id) is None
    assert store.prune() == 1
    assert payload not in store.path.read_bytes()
    assert store.put(SCOPE, summary("b" * 32))


def test_scope_collision_and_quota_are_independent(tmp_path: Path) -> None:
    store = SummaryStore(tmp_path, retention_seconds=60, max_per_project=1)
    other = ProjectScope(SCOPE.target_id, "o/other")
    artifact = summary()
    assert store.put(SCOPE, artifact)
    assert store.get(other, artifact.run_id) is None
    with pytest.raises(ValueError, match="different project"):
        store.put(other, artifact)
    assert store.put(other, summary(repository=other.repository))
    with pytest.raises(SummaryConflict):
        store.put(SCOPE, artifact.model_copy(update={"finding_count": 1}))
    with pytest.raises(SummaryCapacity):
        store.put(SCOPE, summary("b" * 32))
    assert store.get(SCOPE, artifact.run_id) == artifact


def test_duplicate_concurrent_uploads_only_store_one_row(tmp_path: Path) -> None:
    store = SummaryStore(tmp_path, retention_seconds=60, max_per_project=1)
    artifact = summary()
    with ThreadPoolExecutor(max_workers=4) as workers:
        outcomes = list(workers.map(lambda _: store.put(SCOPE, artifact), range(8)))
    assert outcomes.count(True) == 1
    assert store.get(SCOPE, artifact.run_id) == artifact
