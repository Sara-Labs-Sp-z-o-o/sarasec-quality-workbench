from __future__ import annotations

import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path, PureWindowsPath

import pytest

from sarasec.core.store import (
    MIGRATIONS,
    Store,
    StoreError,
    _enable_wal,
    _read_only_database_uri,
    migrate,
)


def test_read_only_uri_preserves_unc_path_without_an_authority() -> None:
    path = PureWindowsPath(r"\\localhost\share\state #copy.db")
    assert _read_only_database_uri(path) == (
        "file:%5C%5Clocalhost%5Cshare%5Cstate%20%23copy.db?mode=ro"
    )


def test_migrate_is_idempotent_and_versioned() -> None:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    assert migrate(conn) == len(MIGRATIONS)
    assert migrate(conn) == len(MIGRATIONS)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS)


def test_incremental_migration_preserves_data() -> None:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    migrate(conn)
    conn.execute("INSERT INTO targets VALUES ('a','o/r','/p','d','2026-01-01T00:00:00+00:00')")
    migrate(conn, (*MIGRATIONS, "ALTER TABLE targets ADD COLUMN note TEXT;"))
    assert conn.execute("SELECT id, note FROM targets").fetchall() == [("a", None)]


def test_newer_database_is_refused() -> None:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.execute("PRAGMA user_version = 99")
    with pytest.raises(StoreError):
        migrate(conn)


def test_failed_migration_rolls_back() -> None:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    with pytest.raises(sqlite3.Error):
        migrate(conn, ("CREATE TABLE a (x); CREATE TABLE a (x);",))
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    assert conn.execute("SELECT name FROM sqlite_master").fetchall() == []


def test_register_list_remove(isolated_home: Path) -> None:
    store = Store(isolated_home)
    first_manifest = isolated_home / "m.yaml"
    second_manifest = isolated_home / "m2.yaml"
    store.register_target("a", "o/r", first_manifest, "abc")
    store.register_target("a", "o/r", second_manifest, "def")
    rows = store.list_targets()
    assert [(r.id, r.manifest_path, r.manifest_digest) for r in rows] == [
        ("a", str(second_manifest), "def")
    ]
    assert store.remove_target("a") and not store.remove_target("a")


def test_module_revision_writes_check_scope_and_expected_head(isolated_home: Path) -> None:
    store = Store(isolated_home)
    path = isolated_home / "manifest.yaml"
    store.register_target("a", "o/r", path, "base")
    store.register_target("b", "o/other", path, "base")
    target = store.get_target("a")
    other = store.get_target("b")
    assert target is not None and other is not None
    revision = store.append_module_revision(target, "base", None, "{}")
    with pytest.raises(StoreError, match="changed in another session"):
        store.append_module_revision(target, "base", None, "{}")
    assert store.module_revisions(target, "base") == [revision]
    assert store.module_revisions(target, "different-base") == []
    assert store.module_revisions(other, "base") == []
    store.register_target("a", "o/r", isolated_home / "other.yaml", "base")
    with pytest.raises(StoreError, match="registration changed"):
        store.append_module_revision(target, "base", revision.id, "{}")
    assert store.module_revisions(target, "base") == []
    assert store.remove_target("a")
    store.register_target("a", "o/r", path, "base")
    assert store.module_revisions(target, "base") == []


def _status(store: Store, run_id: str) -> str:
    return {r[0]: r[2] for r in store.list_runs()}[run_id]


def test_recovery_leaves_live_runs_alone(isolated_home: Path) -> None:
    store = Store(isolated_home)
    store.begin_run("live", "t", "2026-01-01T00:00:00+00:00")
    assert store.recover_interrupted() == 0
    assert _status(store, "live") == "running"


def test_recovery_marks_lapsed_leases_incomplete(isolated_home: Path) -> None:
    store = Store(isolated_home)
    store.begin_run("dead", "t", "2026-01-01T00:00:00+00:00")
    with closing(store._connect()) as conn:
        conn.execute("UPDATE runs SET lease_until = '2000-01-01T00:00:00+00:00'")
    assert store.recover_interrupted() == 1
    assert _status(store, "dead") == "incomplete"


def test_recovery_marks_leaseless_runs_incomplete(isolated_home: Path) -> None:
    store = Store(isolated_home)
    store.begin_run("old", "t", "2026-01-01T00:00:00+00:00")
    with closing(store._connect()) as conn:
        conn.execute("UPDATE runs SET lease_until = NULL")
    assert store.recover_interrupted() == 1


def test_keep_alive_renews_the_lease(isolated_home: Path) -> None:
    store = Store(isolated_home)
    store.begin_run("beat", "t", "2026-01-01T00:00:00+00:00")
    with closing(store._connect()) as conn:
        conn.execute("UPDATE runs SET lease_until = '2000-01-01T00:00:00+00:00'")
    with store.keep_alive("beat", interval_s=0.01):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with closing(store._connect()) as conn:
                lease = conn.execute("SELECT lease_until FROM runs").fetchone()[0]
            if lease > "2001":
                break
            time.sleep(0.02)
    assert store.recover_interrupted() == 0


def _locked_db(path: Path) -> sqlite3.Connection:
    holder = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    holder.execute("BEGIN EXCLUSIVE")
    return holder


def test_wal_switch_retries_until_contention_clears(tmp_path: Path) -> None:
    path = tmp_path / "s.db"
    holder = _locked_db(path)
    threading.Timer(0.2, holder.close).start()
    conn = sqlite3.connect(path, timeout=0, isolation_level=None)
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("PRAGMA journal_mode = WAL")
    _enable_wal(conn, timeout_s=5)
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_wal_switch_reports_a_retryable_error_when_contention_persists(tmp_path: Path) -> None:
    path = tmp_path / "s.db"
    holder = _locked_db(path)
    try:
        conn = sqlite3.connect(path, timeout=0, isolation_level=None)
        with pytest.raises(StoreError, match="retry"):
            _enable_wal(conn, timeout_s=0.1)
    finally:
        holder.close()


def test_simultaneous_first_connections_all_succeed(tmp_path: Path) -> None:
    errors: list[BaseException] = []
    for attempt in range(10):
        store = Store(tmp_path / f"home{attempt}")
        barrier = threading.Barrier(16)

        def connect(store: Store = store, barrier: threading.Barrier = barrier) -> None:
            barrier.wait()
            try:
                with closing(store._connect()) as conn:
                    conn.execute("SELECT count(*) FROM targets").fetchone()
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=connect) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    assert errors == []


def test_list_runs_cursor_handles_equal_timestamps_and_newer_insertions(tmp_path: Path) -> None:
    from policy_support import record

    store = Store(tmp_path / "state")
    for index in range(25):
        store.save_run(record(target="demo-app").model_copy(update={"run_id": f"run-{index:02d}"}))
    store.save_run(record(target="another-target").model_copy(update={"run_id": "other"}))
    first = store.list_runs(target_id="demo-app", limit=21)
    assert [row[0] for row in first[:20]] == [f"run-{i:02d}" for i in range(20)]
    cursor = (first[19][3], first[19][0])
    # A cursor uses values, so deleting its originating row does not invalidate it.
    import sqlite3

    with sqlite3.connect(store.path) as conn:
        conn.execute("DELETE FROM runs WHERE run_id = ?", (first[19][0],))
    store.save_run(
        record(target="demo-app").model_copy(
            update={"run_id": "newer", "started_at": "2027-01-01T00:00:00+00:00"}
        )
    )
    second = store.list_runs(target_id="demo-app", limit=21, before=cursor)
    assert [row[0] for row in second] == [f"run-{i:02d}" for i in range(20, 25)]
    assert all(row[1] == "demo-app" for row in second)


def test_save_run_preserves_start_time_and_rolls_back_replacement(tmp_path: Path) -> None:
    from policy_support import module, record

    store = Store(tmp_path / "state")
    original = record(module(), target="demo-app")
    store.begin_run(original.run_id, original.target_id, original.started_at)
    store.save_run(original)
    replacement = original.model_copy(update={"started_at": "2000-01-01T00:00:00+00:00"})
    with pytest.raises(StoreError, match="Cannot change the start time"):
        store.save_run(replacement)
    assert store.get_run(original.run_id) == original
    assert store.list_runs(target_id="demo-app")[0][3] == original.started_at
    # A replacement with the original timestamp still works.
    updated = original.model_copy(update={"profile": "fast"})
    store.save_run(updated)
    assert store.get_run(original.run_id) == updated
