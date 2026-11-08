from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from sarasec.core.store import MIGRATIONS, Store, StoreError, migrate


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
