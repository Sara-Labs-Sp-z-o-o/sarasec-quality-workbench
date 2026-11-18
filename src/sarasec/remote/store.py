"""Separate, bounded SQLite storage for summaries received by a coordinator."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from sarasec.remote.summary import RunSummary, parse_summary


@dataclass(frozen=True)
class ProjectScope:
    target_id: str
    repository: str


class SummaryConflict(ValueError):
    pass


class SummaryCapacity(ValueError):
    pass


class SummaryStore:
    def __init__(
        self,
        directory: Path,
        *,
        retention_seconds: int,
        max_per_project: int,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not 1 <= retention_seconds <= 90 * 86400 or not 1 <= max_per_project <= 10000:
            raise ValueError("invalid summary retention or capacity")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = directory / "run-summaries.sqlite3"
        self.retention_seconds = retention_seconds
        self.max_per_project = max_per_project
        self.clock = clock
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS summaries (
                    target_id TEXT NOT NULL,
                    repository TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    payload BLOB NOT NULL,
                    PRIMARY KEY (target_id, repository, run_id)
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS summaries_expiry ON summaries (expires_at)")

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.path, timeout=5)) as conn, conn:
            conn.execute("PRAGMA secure_delete = ON")
            yield conn

    def put(self, scope: ProjectScope, summary: RunSummary) -> bool:
        """Return whether a new row was stored. Exact retries leave the original expiry intact."""
        if (scope.target_id, scope.repository) != (summary.target_id, summary.repository):
            raise ValueError("run summary belongs to a different project")
        payload = summary.model_dump_json().encode()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            now = self.clock()
            conn.execute("DELETE FROM summaries WHERE expires_at <= ?", (now,))
            key = (scope.target_id, scope.repository, summary.run_id)
            previous = conn.execute(
                "SELECT payload FROM summaries WHERE target_id=? AND repository=? AND run_id=?",
                key,
            ).fetchone()
            if previous is not None:
                if previous[0] != payload:
                    raise SummaryConflict("run ID already has a different summary")
                return False
            count = conn.execute(
                "SELECT COUNT(*) FROM summaries WHERE target_id=? AND repository=?", key[:2]
            ).fetchone()[0]
            if count >= self.max_per_project:
                raise SummaryCapacity("project summary capacity reached")
            conn.execute(
                "INSERT INTO summaries VALUES (?, ?, ?, ?, ?)",
                (*key, now + self.retention_seconds, payload),
            )
        return True

    def get(self, scope: ProjectScope, run_id: str) -> RunSummary | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT payload FROM summaries
                WHERE target_id=? AND repository=? AND run_id=? AND expires_at>?
                """,
                (scope.target_id, scope.repository, run_id, self.clock()),
            ).fetchone()
        return parse_summary(row[0]) if row else None

    def prune(self) -> int:
        with self._connect() as conn:
            return conn.execute(
                "DELETE FROM summaries WHERE expires_at <= ?", (self.clock(),)
            ).rowcount
