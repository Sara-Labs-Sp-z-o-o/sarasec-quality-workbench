"""Local SQLite state with explicit, ordered schema migrations."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from pathlib import Path, PurePath
from urllib.parse import quote

from platformdirs import user_data_dir

from sarasec.config.loader import canonical_json, sha256_hex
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
    "ALTER TABLE runs ADD COLUMN lease_until TEXT;",
    """
    CREATE TABLE plugins (
        plugin_id TEXT PRIMARY KEY,
        plugin_version TEXT NOT NULL,
        package_digest TEXT NOT NULL,
        source_path TEXT NOT NULL,
        descriptor_json TEXT NOT NULL,
        registered_at TEXT NOT NULL
    );
    CREATE TABLE plugin_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        plugin_id TEXT NOT NULL,
        action TEXT NOT NULL,
        from_version TEXT,
        to_version TEXT,
        package_digest TEXT,
        host_api TEXT NOT NULL,
        note TEXT,
        at TEXT NOT NULL
    );
    CREATE INDEX plugin_events_plugin ON plugin_events (plugin_id, id);
    """,
    """
    CREATE TABLE module_revisions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_id TEXT NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
        repository TEXT NOT NULL,
        manifest_path TEXT NOT NULL,
        base_digest TEXT NOT NULL,
        settings_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX module_revisions_target ON module_revisions
        (target_id, repository, manifest_path, base_digest, id);
    """,
    "ALTER TABLE module_revisions ADD COLUMN policy_owner TEXT;",
    """
    CREATE TABLE finding_triage (
        id INTEGER PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES runs (run_id) ON DELETE CASCADE,
        module_key TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        target_id TEXT NOT NULL,
        repository TEXT,
        action TEXT NOT NULL CHECK (action IN ('acknowledged', 'assigned')),
        owner TEXT NOT NULL,
        reason TEXT NOT NULL,
        expires_on TEXT NOT NULL,
        recorded_at TEXT NOT NULL
    );
    CREATE INDEX finding_triage_subject ON finding_triage
        (run_id, module_key, finding_id, fingerprint, id);
    """,
    "ALTER TABLE finding_triage ADD COLUMN report_identity TEXT;",
)


LEASE_S = 60.0
HEARTBEAT_S = 15.0
BUSY_TIMEOUT_S = 5.0
_SQLITE_SIDECARS = ("-journal", "-wal", "-shm")


def _utc_iso(offset_s: float = 0.0) -> str:
    return (datetime.now(UTC) + timedelta(seconds=offset_s)).isoformat(timespec="seconds")


class StoreError(Exception):
    pass


def _is_busy(exc: sqlite3.OperationalError) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    if code is None:
        return "locked" in str(exc) or "busy" in str(exc)
    return code & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


def _enable_wal(conn: sqlite3.Connection, timeout_s: float = BUSY_TIMEOUT_S) -> None:
    """Switch to WAL, retrying lock contention that SQLite reports without waiting.

    Converting a rollback-journal database to WAL escalates from a shared to an exclusive
    lock; when two connections race that upgrade, SQLite returns SQLITE_BUSY immediately
    (to avoid deadlock) instead of invoking the busy handler, so we back off ourselves.
    """
    deadline = time.monotonic() + timeout_s
    delay = 0.005
    while True:
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            return
        except sqlite3.OperationalError as exc:
            if not _is_busy(exc):
                raise
            if time.monotonic() >= deadline:
                raise StoreError(
                    "the sarasec database is busy (another sarasec process is starting up);"
                    " retry the command"
                ) from exc
            time.sleep(delay)
            delay = min(delay * 2, 0.1)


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
            conn.execute("BEGIN IMMEDIATE")
            # Another process may have applied this step while we waited for the lock.
            if int(conn.execute("PRAGMA user_version").fetchone()[0]) > version:
                conn.execute("ROLLBACK")
                continue
            for statement in filter(None, (s.strip() for s in migrations[version].split(";"))):
                conn.execute(statement)
            conn.execute(f"PRAGMA user_version = {version + 1}")
            conn.execute("COMMIT")
        except sqlite3.Error:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    return len(migrations)


def _schema_objects(conn: sqlite3.Connection) -> set[tuple[object, ...]]:
    """Read required objects and key definitions independently of DDL formatting."""
    objects = set(
        conn.execute(
            """
            SELECT schema.type, schema.name, schema.tbl_name, columns.name, upper(columns.type),
                   columns."notnull", columns.dflt_value, columns.pk
            FROM sqlite_schema AS schema
            LEFT JOIN pragma_table_info(schema.name) AS columns ON schema.type = 'table'
            WHERE schema.name NOT GLOB 'sqlite_*'
            """
        )
    )
    references = set(
        conn.execute(
            """
            SELECT 'foreign_key', schema.name, keys.id, keys.seq, keys."table",
                   keys."from", keys."to", keys.on_update, keys.on_delete
            FROM sqlite_schema AS schema JOIN pragma_foreign_key_list(schema.name) AS keys
            WHERE schema.type = 'table' AND schema.name NOT GLOB 'sqlite_*'
            """
        )
    )
    return objects | references


def _read_only_database_uri(path: PurePath) -> str:
    uri = path.as_uri()
    if not uri.startswith("file:///"):
        # SQLite builds normally reject URI authorities. Keep the native UNC path
        # entirely in the percent-encoded filename component.
        uri = f"file:{quote(str(path), safe='')}"
    return f"{uri}?mode=ro"


def _check_backup_destination(destination: Path) -> None:
    for suffix in ("", *_SQLITE_SIDECARS):
        path = Path(f"{destination}{suffix}")
        if os.path.lexists(path):
            raise FileExistsError(path)


@dataclass(frozen=True)
class StoredPlugin:
    plugin_id: str
    plugin_version: str
    package_digest: str
    source_path: str
    descriptor_json: str
    registered_at: str


@dataclass(frozen=True)
class PluginEvent:
    plugin_id: str
    action: str
    from_version: str | None
    to_version: str | None
    package_digest: str | None
    host_api: str
    note: str | None
    at: str


_PLUGIN_COLUMNS = (
    "plugin_id, plugin_version, package_digest, source_path, descriptor_json, registered_at"
)


class PluginTransaction:
    """Plugin registry reads and writes on one connection.

    Obtained from :meth:`Store.plugin_transaction`, it runs inside ``BEGIN IMMEDIATE``: the
    write lock is taken before the first read, so a check made here cannot be invalidated by
    another writer before the save. :class:`Store` also uses it for plain, lock-free reads.
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def list_plugins(self) -> list[StoredPlugin]:
        rows = self._conn.execute(
            f"SELECT {_PLUGIN_COLUMNS} FROM plugins ORDER BY plugin_id"
        ).fetchall()
        return [StoredPlugin(*r) for r in rows]

    def get_plugin(self, plugin_id: str) -> StoredPlugin | None:
        row = self._conn.execute(
            f"SELECT {_PLUGIN_COLUMNS} FROM plugins WHERE plugin_id = ?", (plugin_id,)
        ).fetchone()
        return StoredPlugin(*row) if row else None

    def save_plugin(self, plugin: StoredPlugin, event: PluginEvent) -> None:
        self._conn.execute(
            f"INSERT OR REPLACE INTO plugins ({_PLUGIN_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?)",
            (
                plugin.plugin_id,
                plugin.plugin_version,
                plugin.package_digest,
                plugin.source_path,
                plugin.descriptor_json,
                plugin.registered_at,
            ),
        )
        Store._insert_event(self._conn, event)


@dataclass(frozen=True)
class RegisteredTarget:
    id: str
    repository: str
    manifest_path: str
    manifest_digest: str
    registered_at: str


@dataclass(frozen=True)
class ModuleRevision:
    id: int
    settings_json: str
    created_at: str
    policy_owner: str | None = None


class TriageAction(StrEnum):
    ACKNOWLEDGED = "acknowledged"
    ASSIGNED = "assigned"


@dataclass(frozen=True)
class FindingTriage:
    action: str
    owner: str
    reason: str
    expires_on: str
    recorded_at: str


def _triage_report_identity(report: RunRecord) -> str:
    return sha256_hex(canonical_json(report.model_dump(mode="json", exclude_defaults=True)))


_MODULE_REVISIONS = """
    SELECT r.id, r.settings_json, r.created_at, r.policy_owner
    FROM module_revisions AS r JOIN targets AS t ON t.id = r.target_id
        AND t.repository = r.repository AND t.manifest_path = r.manifest_path
    WHERE r.target_id = ? AND r.repository = ? AND r.manifest_path = ? AND r.base_digest = ?
    ORDER BY r.id DESC
"""


class Store:
    def __init__(self, home: Path | None = None) -> None:
        self.home = home or default_home()
        self.path = self.home / "sarasec.db"

    def _connect(self) -> sqlite3.Connection:
        self.home.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=BUSY_TIMEOUT_S, isolation_level=None)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            _enable_wal(conn)
            migrate(conn)
        except BaseException:
            conn.close()
            raise
        return conn

    @staticmethod
    def _connect_read_only(path: Path) -> sqlite3.Connection:
        return sqlite3.connect(
            _read_only_database_uri(path.absolute()), uri=True, timeout=BUSY_TIMEOUT_S
        )

    def register_target(
        self,
        target_id: str,
        repository: str,
        manifest_path: Path,
        digest: str,
        *,
        replace: bool = True,
    ) -> None:
        now = datetime.now(UTC).replace(microsecond=0).isoformat()
        conflict = (
            " ON CONFLICT(id) DO UPDATE SET repository=excluded.repository,"
            " manifest_path=excluded.manifest_path, manifest_digest=excluded.manifest_digest"
            if replace
            else " ON CONFLICT(id) DO NOTHING"
        )
        with closing(self._connect()) as conn:
            result = conn.execute(
                "INSERT INTO targets"
                " (id, repository, manifest_path, manifest_digest, registered_at)"
                " VALUES (?, ?, ?, ?, ?)" + conflict,
                (target_id, repository, str(manifest_path), digest, now),
            )
            if result.rowcount == 0:
                raise StoreError(f"Target {target_id!r} is already registered.")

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

    def module_revisions(
        self, target: RegisteredTarget, base_digest: str, *, latest_only: bool = False
    ) -> list[ModuleRevision]:
        query = _MODULE_REVISIONS + (" LIMIT 1" if latest_only else "")
        with closing(self._connect()) as conn:
            rows = conn.execute(
                query, (target.id, target.repository, target.manifest_path, base_digest)
            ).fetchall()
        return [ModuleRevision(*row) for row in rows]

    def append_module_revision(
        self,
        target: RegisteredTarget,
        base_digest: str,
        expected_revision: int | None,
        settings_json: str,
        *,
        policy_owner: str | None = None,
    ) -> ModuleRevision:
        scope = (target.id, target.repository, target.manifest_path, base_digest)
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            with conn:
                if not conn.execute(
                    "SELECT 1 FROM targets WHERE id = ? AND repository = ? AND manifest_path = ?",
                    scope[:3],
                ).fetchone():
                    raise StoreError("Target registration changed. Reopen Modules.")
                latest = conn.execute(_MODULE_REVISIONS + " LIMIT 1", scope).fetchone()
                if (latest[0] if latest else None) != expected_revision:
                    raise StoreError("Module settings changed in another session. Reopen Modules.")
                timestamp = _utc_iso()
                revision = conn.execute(
                    "INSERT INTO module_revisions"
                    " (target_id, repository, manifest_path, base_digest,"
                    " settings_json, created_at, policy_owner)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
                    (*scope, settings_json, timestamp, policy_owner),
                ).fetchone()
                assert revision is not None
                return ModuleRevision(revision[0], settings_json, timestamp, policy_owner)

    # ---- plugins ----------------------------------------------------------

    @contextmanager
    def plugin_transaction(self) -> Iterator[PluginTransaction]:
        """Run registry checks and the write that depends on them in one transaction."""
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield PluginTransaction(conn)
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

    def list_plugins(self) -> list[StoredPlugin]:
        with closing(self._connect()) as conn:
            return PluginTransaction(conn).list_plugins()

    def get_plugin(self, plugin_id: str) -> StoredPlugin | None:
        with closing(self._connect()) as conn:
            return PluginTransaction(conn).get_plugin(plugin_id)

    def save_plugin(self, plugin: StoredPlugin, event: PluginEvent) -> None:
        """Insert or replace a registration and record its lifecycle event atomically."""
        with self.plugin_transaction() as tx:
            tx.save_plugin(plugin, event)

    def remove_plugin(self, plugin_id: str, event: PluginEvent) -> bool:
        """Remove a registration. Historical run reports are kept."""
        with closing(self._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                removed = (
                    conn.execute("DELETE FROM plugins WHERE plugin_id = ?", (plugin_id,)).rowcount
                    > 0
                )
                if removed:
                    self._insert_event(conn, event)
                conn.execute("COMMIT")
            except sqlite3.Error:
                conn.execute("ROLLBACK")
                raise
        return removed

    def plugin_events(self, plugin_id: str) -> list[PluginEvent]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT plugin_id, action, from_version, to_version, package_digest, host_api,"
                " note, at FROM plugin_events WHERE plugin_id = ? ORDER BY id",
                (plugin_id,),
            ).fetchall()
        return [PluginEvent(*r) for r in rows]

    @staticmethod
    def _insert_event(conn: sqlite3.Connection, event: PluginEvent) -> None:
        conn.execute(
            "INSERT INTO plugin_events (plugin_id, action, from_version, to_version,"
            " package_digest, host_api, note, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event.plugin_id,
                event.action,
                event.from_version,
                event.to_version,
                event.package_digest,
                event.host_api,
                event.note,
                event.at,
            ),
        )

    # ---- runs -------------------------------------------------------------

    def begin_run(self, run_id: str, target_id: str, started_at: str) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT INTO runs (run_id, target_id, status, started_at, lease_until)"
                " VALUES (?, ?, ?, ?, ?)",
                (run_id, target_id, RunStatus.RUNNING.value, started_at, _utc_iso(LEASE_S)),
            )

    def heartbeat(self, run_id: str) -> None:
        """Extend the lease of a live run so other invocations do not recover it."""
        with closing(self._connect()) as conn:
            conn.execute(
                "UPDATE runs SET lease_until = ? WHERE run_id = ? AND status = ?",
                (_utc_iso(LEASE_S), run_id, RunStatus.RUNNING.value),
            )

    @contextmanager
    def keep_alive(self, run_id: str, interval_s: float = HEARTBEAT_S) -> Iterator[None]:
        """Renew the run's lease from a background thread while the run executes."""
        stop = threading.Event()

        def beat() -> None:
            while not stop.wait(interval_s):
                try:
                    self.heartbeat(run_id)
                except sqlite3.Error:
                    continue  # a missed beat only matters if the lease then lapses

        thread = threading.Thread(target=beat, daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(timeout=interval_s + 1)

    def save_run(self, record: RunRecord) -> None:
        """Persist a finished run atomically (run, module results and findings together)."""
        with closing(self._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    "SELECT started_at FROM runs WHERE run_id = ?", (record.run_id,)
                ).fetchone()
                if existing is not None and existing[0] != record.started_at:
                    raise StoreError("Cannot change the start time of an existing run")
                conn.execute("DELETE FROM module_results WHERE run_id = ?", (record.run_id,))
                conn.execute("DELETE FROM findings WHERE run_id = ?", (record.run_id,))
                conn.execute(
                    "INSERT INTO runs (run_id, target_id, status, started_at, finished_at,"
                    " repository, head_sha, base_sha, context, profile, plan_digest,"
                    " manifest_digest, report_digest, report_json)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    " ON CONFLICT(run_id) DO UPDATE SET target_id=excluded.target_id,"
                    " status=excluded.status, finished_at=excluded.finished_at,"
                    " repository=excluded.repository, head_sha=excluded.head_sha,"
                    " base_sha=excluded.base_sha, context=excluded.context,"
                    " profile=excluded.profile,"
                    " plan_digest=excluded.plan_digest, manifest_digest=excluded.manifest_digest,"
                    " report_digest=excluded.report_digest, report_json=excluded.report_json,"
                    " lease_until=NULL",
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
            except (sqlite3.Error, StoreError):
                conn.execute("ROLLBACK")
                raise

    def get_run(self, run_id: str) -> RunRecord | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT report_json FROM runs WHERE run_id = ?", (run_id,)
            ).fetchone()
        return RunRecord.model_validate_json(row[0]) if row and row[0] else None

    def latest_report(self, target_id: str) -> RunRecord | None:
        """Return the latest report by start time, breaking ties by insertion order."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT report_json FROM runs WHERE target_id = ? AND report_json IS NOT NULL"
                " ORDER BY started_at DESC, rowid DESC LIMIT 1",
                (target_id,),
            ).fetchone()
        return RunRecord.model_validate_json(row[0]) if row else None

    @staticmethod
    def _triage_report_json(conn: sqlite3.Connection, expected: RunRecord) -> str:
        row = conn.execute(
            "SELECT report_json FROM runs WHERE run_id = ?", (expected.run_id,)
        ).fetchone()
        if not row or not row[0]:
            raise StoreError("This run no longer has a stored report.")
        raw: str = row[0]
        if RunRecord.model_validate_json(raw) != expected:
            raise StoreError("The stored report changed. Reopen the finding.")
        return raw

    def list_finding_triage(
        self, report: RunRecord, module: str, finding_id: str, fingerprint: str
    ) -> list[FindingTriage]:
        with closing(self._connect()) as conn:
            raw = self._triage_report_json(conn, report)
            rows = conn.execute(
                "SELECT t.action, t.owner, t.reason, t.expires_on, t.recorded_at"
                " FROM finding_triage t JOIN runs r ON r.run_id = t.run_id"
                " AND r.target_id = t.target_id AND r.repository IS t.repository"
                " WHERE t.run_id = ? AND t.module_key = ? AND t.finding_id = ?"
                " AND t.fingerprint = ? AND t.report_identity = ? AND r.report_json = ?"
                " ORDER BY t.id DESC LIMIT 20",
                (
                    report.run_id,
                    module,
                    finding_id,
                    fingerprint,
                    _triage_report_identity(report),
                    raw,
                ),
            ).fetchall()
        return [FindingTriage(*row) for row in rows]

    def add_finding_triage(
        self,
        report: RunRecord,
        module: str,
        finding_id: str,
        fingerprint: str,
        action: TriageAction,
        *,
        owner: str,
        reason: str,
        expires_on: date,
    ) -> None:
        owner, reason = owner.strip(), reason.strip()
        if not (1 <= len(owner) <= 100 and owner.isprintable()):
            raise ValueError("Enter a printable owner name of at most 100 characters.")
        if not (1 <= len(reason) <= 500 and reason.isprintable()):
            raise ValueError("Enter a printable reason of at most 500 characters.")
        if expires_on < datetime.now(UTC).date():
            raise ValueError("Choose an expiry of today or later.")
        with closing(self._connect()) as conn:
            raw = self._triage_report_json(conn, report)
            if not any(
                (result.key, finding.finding_id, finding.fingerprint)
                == (module, finding_id, fingerprint)
                for result in report.modules
                for finding in result.findings
            ):
                raise StoreError("This finding is no longer in the stored module.")
            inserted = conn.execute(
                "INSERT INTO finding_triage"
                " (run_id, module_key, finding_id, fingerprint, target_id, repository,"
                " report_identity, action, owner, reason, expires_on, recorded_at)"
                " SELECT run_id, ?, ?, ?, target_id, repository, ?, ?, ?, ?, ?, ? FROM runs"
                " WHERE run_id = ? AND report_json = ? RETURNING id",
                (
                    module,
                    finding_id,
                    fingerprint,
                    _triage_report_identity(report),
                    action.value,
                    owner,
                    reason,
                    expires_on.isoformat(),
                    _utc_iso(),
                    report.run_id,
                    raw,
                ),
            ).fetchone()
        if inserted is None:
            raise StoreError("The stored report changed. Reopen the finding.")

    def list_runs(
        self,
        target_id: str | None = None,
        limit: int = 20,
        *,
        before: tuple[str, str] | None = None,
    ) -> list[tuple[str, str, str, str]]:
        """Return (run_id, target_id, status, started_at), newest first.

        A cursor is (started_at, run_id); equal timestamps are ordered by run ID.
        """
        query = "SELECT run_id, target_id, status, started_at FROM runs"
        conditions: list[str] = []
        args: list[object] = []
        if target_id is not None:
            conditions.append("target_id = ?")
            args.append(target_id)
        if before is not None:
            started_at, run_id = before
            conditions.append("(started_at < ? OR (started_at = ? AND run_id > ?))")
            args.extend((started_at, started_at, run_id))
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY started_at DESC, run_id LIMIT ?"
        with closing(self._connect()) as conn:
            rows = conn.execute(query, (*args, limit)).fetchall()
        return [(r[0], r[1], r[2], r[3]) for r in rows]

    def recover_interrupted(self) -> int:
        """Mark 'running' runs whose lease lapsed (crash, power loss) as incomplete.

        A run held by a live process renews its lease, so concurrent invocations never
        touch it. Runs without a lease (written by an older version) count as abandoned.
        """
        with closing(self._connect()) as conn:
            return conn.execute(
                "UPDATE runs SET status = ?, note = ?"
                " WHERE status = ? AND (lease_until IS NULL OR lease_until < ?)",
                (
                    RunStatus.INCOMPLETE.value,
                    "interrupted before completion",
                    RunStatus.RUNNING.value,
                    _utc_iso(),
                ),
            ).rowcount

    def prune_runs(self, keep: int, *, target_id: str | None = None, preview: bool = False) -> int:
        """Count or remove older non-running runs, keeping the newest per target."""
        if not 0 <= keep <= 2**63 - 1:
            raise StoreError("Retention count must fit a non-negative SQLite integer")
        target_filter = " AND target_id = ?" if target_id is not None else ""
        scope = (target_id,) if target_id is not None else ()
        candidates = (
            " SELECT run_id FROM ("
            "  SELECT run_id, ROW_NUMBER() OVER ("
            "   PARTITION BY target_id ORDER BY started_at DESC, run_id) AS rn FROM runs"
            f"  WHERE status != ?{target_filter})"
            " WHERE rn > ?"
        )
        args = (RunStatus.RUNNING.value, *scope, keep)
        with closing(self._connect()) as conn:
            if preview:
                (count,) = conn.execute(f"SELECT count(*) FROM ({candidates})", args).fetchone()
                return int(count)
            return conn.execute(f"DELETE FROM runs WHERE run_id IN ({candidates})", args).rowcount

    def check_integrity(self, *, read_only: bool = False, database: Path | None = None) -> bool:
        """Check the current state or open an explicitly selected database read-only."""
        read_only = read_only or database is not None
        connection = (
            self._connect_read_only(database or self.path) if read_only else self._connect()
        )
        with closing(connection) as conn:
            conn.execute("BEGIN")
            if read_only:
                (version,) = conn.execute("PRAGMA user_version").fetchone()
                if not 1 <= version <= len(MIGRATIONS):
                    raise StoreError(f"Unsupported local state schema version {version}.")
                with closing(sqlite3.connect(":memory:")) as reference:
                    migrate(reference, MIGRATIONS[:version])
                    if not _schema_objects(reference) <= _schema_objects(conn):
                        raise StoreError(
                            "Local state schema is missing required objects, columns, or keys."
                        )
            return (
                conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
                and conn.execute("PRAGMA foreign_key_check").fetchone() is None
            )

    def backup(self, destination: Path) -> None:
        """Write a consistent SQLite snapshot and publish it without replacing a file."""
        _check_backup_destination(destination)
        with closing(self._connect_read_only(self.path)) as source:
            # Fix the read snapshot before copying so live writers cannot restart the backup.
            source.execute("BEGIN")
            (version,) = source.execute("PRAGMA user_version").fetchone()
            if version == 0:
                raise StoreError("No initialized local state database exists.")
            destination.parent.mkdir(parents=True, exist_ok=True)
            # SQLite may resolve aliases before choosing the filename for its sidecars.
            _, _, filename = source.execute("PRAGMA database_list").fetchone()
            source_path = Path(filename)
            reserved = {f"{source_path.name}{suffix}".casefold() for suffix in _SQLITE_SIDECARS}
            if destination.name.casefold() in reserved and destination.parent.samefile(
                source_path.parent
            ):
                raise StoreError("The backup filename is reserved for a local SQLite sidecar.")
            with tempfile.TemporaryDirectory(
                prefix=".sarasec-backup-", dir=destination.parent
            ) as directory:
                staged = Path(directory) / "state.sqlite3"
                staged.touch(mode=0o600, exist_ok=False)
                with closing(sqlite3.connect(staged)) as backup:
                    source.backup(backup)
                    if backup.execute("PRAGMA journal_mode = DELETE").fetchone() != ("delete",):
                        raise StoreError("Cannot finalize the backup as a standalone database.")
                _check_backup_destination(destination)
                os.link(staged, destination)
