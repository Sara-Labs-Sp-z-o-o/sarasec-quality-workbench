"""Local SQLite state with explicit, ordered schema migrations."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Sequence
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from platformdirs import user_data_dir

MIGRATIONS: tuple[str, ...] = (
    """
    CREATE TABLE targets (
        id TEXT PRIMARY KEY,
        repository TEXT NOT NULL,
        manifest_path TEXT NOT NULL,
        manifest_digest TEXT NOT NULL,
        registered_at TEXT NOT NULL
    );
    """,
)


class StoreError(Exception):
    pass


def default_home() -> Path:
    override = os.environ.get("SARASEC_HOME")
    return Path(override) if override else Path(user_data_dir("sarasec"))


def migrate(conn: sqlite3.Connection, migrations: Sequence[str] = MIGRATIONS) -> int:
    """Apply pending migrations in order; refuse databases from a newer version."""
    current = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if current > len(migrations):
        raise StoreError(
            f"database schema v{current} is newer than this sarasec (v{len(migrations)})"
        )
    for version in range(current, len(migrations)):
        try:
            conn.execute("BEGIN")
            for statement in filter(None, (s.strip() for s in migrations[version].split(";"))):
                conn.execute(statement)
            conn.execute(f"PRAGMA user_version = {version + 1}")
            conn.execute("COMMIT")
        except sqlite3.Error:
            conn.execute("ROLLBACK")
            raise
    return len(migrations)


@dataclass(frozen=True)
class RegisteredTarget:
    id: str
    repository: str
    manifest_path: str
    manifest_digest: str
    registered_at: str


class Store:
    def __init__(self, home: Path | None = None) -> None:
        self.home = home or default_home()
        self.path = self.home / "sarasec.db"

    def _connect(self) -> sqlite3.Connection:
        self.home.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, isolation_level=None)
        conn.execute("PRAGMA foreign_keys = ON")
        migrate(conn)
        return conn

    def register_target(
        self, target_id: str, repository: str, manifest_path: Path, digest: str
    ) -> None:
        now = datetime.now(UTC).replace(microsecond=0).isoformat()
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT INTO targets"
                " (id, repository, manifest_path, manifest_digest, registered_at)"
                " VALUES (?, ?, ?, ?, ?)"
                " ON CONFLICT(id) DO UPDATE SET repository=excluded.repository,"
                " manifest_path=excluded.manifest_path, manifest_digest=excluded.manifest_digest",
                (target_id, repository, str(manifest_path), digest, now),
            )

    def list_targets(self) -> list[RegisteredTarget]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, repository, manifest_path, manifest_digest, registered_at"
                " FROM targets ORDER BY id"
            ).fetchall()
        return [RegisteredTarget(*r) for r in rows]

    def get_target(self, target_id: str) -> RegisteredTarget | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT id, repository, manifest_path, manifest_digest, registered_at"
                " FROM targets WHERE id = ?",
                (target_id,),
            ).fetchone()
        return RegisteredTarget(*row) if row else None

    def remove_target(self, target_id: str) -> bool:
        with closing(self._connect()) as conn:
            return conn.execute("DELETE FROM targets WHERE id = ?", (target_id,)).rowcount > 0
