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

from sarasec.findings.models import RunRecord, RunStatus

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
    """
    CREATE TABLE runs (
        run_id TEXT PRIMARY KEY,
        target_id TEXT NOT NULL,
        status TEXT NOT NULL,
        started_at TEXT NOT NULL,
        finished_at TEXT,
        repository TEXT,
        head_sha TEXT,
        base_sha TEXT,
        context TEXT,
        profile TEXT,
        plan_digest TEXT,
        manifest_digest TEXT,
        report_digest TEXT,
        note TEXT,
        report_json TEXT
    );
    CREATE INDEX runs_target_started ON runs (target_id, started_at);
    CREATE TABLE module_results (
        run_id TEXT NOT NULL REFERENCES runs (run_id) ON DELETE CASCADE,
        key TEXT NOT NULL,
        status TEXT NOT NULL,
        reason TEXT,
        duration_ms INTEGER NOT NULL,
        PRIMARY KEY (run_id, key)
    );
    CREATE TABLE findings (
        run_id TEXT NOT NULL REFERENCES runs (run_id) ON DELETE CASCADE,
        finding_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        engine TEXT NOT NULL,
        severity TEXT NOT NULL,
        path TEXT NOT NULL,
        line_start INTEGER,
        baseline_relation TEXT NOT NULL,
        verification_status TEXT NOT NULL,
        status TEXT NOT NULL,
        PRIMARY KEY (run_id, finding_id)
    );
    CREATE INDEX findings_fingerprint ON findings (fingerprint);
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
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA busy_timeout = 5000")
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

    # ---- runs -------------------------------------------------------------

    def begin_run(self, run_id: str, target_id: str, started_at: str) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT INTO runs (run_id, target_id, status, started_at) VALUES (?, ?, ?, ?)",
                (run_id, target_id, RunStatus.RUNNING.value, started_at),
            )

    def save_run(self, record: RunRecord) -> None:
        """Persist a finished run atomically (run, module results and findings together)."""
        with closing(self._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM runs WHERE run_id = ?", (record.run_id,))
                conn.execute(
                    "INSERT INTO runs (run_id, target_id, status, started_at, finished_at,"
                    " repository, head_sha, base_sha, context, profile, plan_digest,"
                    " manifest_digest, report_digest, report_json)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        record.run_id,
                        record.target_id,
                        record.status.value,
                        record.started_at,
                        record.finished_at,
                        record.repository,
                        record.head_sha,
                        record.base_sha,
                        record.context,
                        record.profile,
                        record.plan_digest,
                        record.manifest_digest,
                        record.report_digest,
                        record.model_dump_json(),
                    ),
                )
                for m in record.modules:
                    conn.execute(
                        "INSERT INTO module_results (run_id, key, status, reason, duration_ms)"
                        " VALUES (?, ?, ?, ?, ?)",
                        (record.run_id, m.key, m.status.value, m.reason, m.duration_ms),
                    )
                    for f in m.findings:
                        conn.execute(
                            "INSERT OR REPLACE INTO findings (run_id, finding_id, fingerprint,"
                            " rule_id, engine, severity, path, line_start, baseline_relation,"
                            " verification_status, status)"
                            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (
                                record.run_id,
                                f.finding_id,
                                f.fingerprint,
                                f.rule_id,
                                f.engine,
                                f.severity.value,
                                f.path,
                                f.span.line_start if f.span else None,
                                f.baseline_relation.value,
                                f.verification_status.value,
                                f.status,
                            ),
                        )
                conn.execute("COMMIT")
            except sqlite3.Error:
                conn.execute("ROLLBACK")
                raise

    def get_run(self, run_id: str) -> RunRecord | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT report_json FROM runs WHERE run_id = ?", (run_id,)
            ).fetchone()
        return RunRecord.model_validate_json(row[0]) if row and row[0] else None

    def list_runs(
        self, target_id: str | None = None, limit: int = 20
    ) -> list[tuple[str, str, str, str]]:
        """Return (run_id, target_id, status, started_at), newest first."""
        query = "SELECT run_id, target_id, status, started_at FROM runs"
        args: tuple[object, ...] = ()
        if target_id is not None:
            query += " WHERE target_id = ?"
            args = (target_id,)
        query += " ORDER BY started_at DESC, run_id LIMIT ?"
        with closing(self._connect()) as conn:
            rows = conn.execute(query, (*args, limit)).fetchall()
        return [(r[0], r[1], r[2], r[3]) for r in rows]

    def recover_interrupted(self) -> int:
        """Mark runs left in 'running' (crash, power loss) as incomplete."""
        with closing(self._connect()) as conn:
            return conn.execute(
                "UPDATE runs SET status = ?, note = ? WHERE status = ?",
                (
                    RunStatus.INCOMPLETE.value,
                    "interrupted before completion",
                    RunStatus.RUNNING.value,
                ),
            ).rowcount

    def prune_runs(self, keep: int) -> int:
        """Keep only the newest `keep` runs per target; findings cascade."""
        with closing(self._connect()) as conn:
            return conn.execute(
                "DELETE FROM runs WHERE run_id IN ("
                " SELECT run_id FROM ("
                "  SELECT run_id, ROW_NUMBER() OVER ("
                "   PARTITION BY target_id ORDER BY started_at DESC, run_id) AS rn FROM runs)"
                " WHERE rn > ?)",
                (keep,),
            ).rowcount

    def check_integrity(self) -> bool:
        with closing(self._connect()) as conn:
            return bool(conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok")
