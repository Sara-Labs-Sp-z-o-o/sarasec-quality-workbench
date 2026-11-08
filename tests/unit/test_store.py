from __future__ import annotations

import sqlite3
from contextlib import closing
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
    store.register_target("a", "o/r", Path("/m.yaml"), "abc")
    store.register_target("a", "o/r", Path("/m2.yaml"), "def")
    rows = store.list_targets()
    expected = [("a", str(Path("/m2.yaml")), "def")]
    assert [(r.id, r.manifest_path, r.manifest_digest) for r in rows] == expected
    assert store.remove_target("a") and not store.remove_target("a")


# ---- run persistence -------------------------------------------------------

from sarasec.findings.models import (  # noqa: E402
    Confidence,
    Coverage,
    Finding,
    ModuleResult,
    ModuleStatus,
    RunRecord,
    RunStatus,
    Severity,
    VerificationStatus,
)


def make_run(run_id: str, started: str, target: str = "t") -> RunRecord:
    finding = Finding(
        finding_id="F-1",
        fingerprint="fp",
        category="lint",
        rule_id="R",
        engine="e",
        engine_version="1",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        path="a.py",
        span=None,
        symbol=None,
        message="m",
        evidence_ref=None,
        evidence_excerpt=None,
        remediation_guidance=None,
        first_seen=started,
        last_seen=started,
        verification_status=VerificationStatus.VERIFIED,
        provenance=(),
    )
    module = ModuleResult(
        key="quality.ruff",
        status=ModuleStatus.FINDINGS,
        mode="audit",
        coverage=Coverage(analyzed=1),
        findings=(finding,),
    )
    return RunRecord(
        run_id=run_id,
        target_id=target,
        repository="o/r",
        head_sha=None,
        base_sha=None,
        context="local",
        profile="fast",
        status=RunStatus.PASSED,
        plan_digest="p",
        manifest_digest="m",
        policy_digest=None,
        ruleset_digest=None,
        scanner_versions={},
        started_at=started,
        finished_at=started,
        limits_used={},
        modules=(module,),
        report_digest="d",
    )


def test_save_and_get_run_roundtrip(isolated_home: Path) -> None:
    store = Store(isolated_home)
    rec = make_run("r1", "2026-01-01T00:00:00+00:00")
    store.begin_run("r1", "t", rec.started_at)
    store.save_run(rec)
    assert store.get_run("r1") == rec
    assert store.list_runs() == [("r1", "t", "passed", rec.started_at)]
    assert store.get_run("missing") is None


def test_wal_and_integrity(isolated_home: Path) -> None:
    store = Store(isolated_home)
    store.register_target("a", "o/r", Path("/m"), "d")
    with closing(sqlite3.connect(store.path)) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert store.check_integrity()


def test_interrupted_runs_are_recovered(isolated_home: Path) -> None:
    store = Store(isolated_home)
    store.begin_run("r1", "t", "2026-01-01T00:00:00+00:00")
    assert store.recover_interrupted() == 1
    assert store.list_runs()[0][2] == "incomplete"
    assert store.get_run("r1") is None
    assert store.recover_interrupted() == 0


def test_save_run_is_atomic(isolated_home: Path) -> None:
    store = Store(isolated_home)
    good = make_run("r1", "2026-01-01T00:00:00+00:00")
    dup = good.model_copy(
        update={
            "modules": (
                good.modules[0],
                good.modules[0],  # duplicate module key violates the primary key
            )
        }
    )
    with pytest.raises(sqlite3.Error):
        store.save_run(dup)
    assert store.list_runs() == []
    with closing(sqlite3.connect(store.path)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0


def test_prune_keeps_newest_per_target_and_cascades(isolated_home: Path) -> None:
    store = Store(isolated_home)
    for i in range(4):
        store.save_run(make_run(f"r{i}", f"2026-01-0{i + 1}T00:00:00+00:00"))
    store.save_run(make_run("other", "2026-01-01T00:00:00+00:00", target="u"))
    assert store.prune_runs(keep=2) == 2
    ids = {r[0] for r in store.list_runs(limit=10)}
    assert ids == {"r2", "r3", "other"}
    with closing(sqlite3.connect(store.path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 3


def test_secret_never_reaches_database_file(isolated_home: Path) -> None:
    from sarasec.findings.models import RawFinding
    from sarasec.findings.normalizer import normalize_findings

    secret = "ghp_" + "s" * 36
    raw = RawFinding(
        rule_id="S1",
        category="secret",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        path="a.py",
        message=f"found {secret}",
        evidence=f"TOKEN={secret}",
        context=secret,
    )
    found = normalize_findings([raw], engine="x", engine_version=None, seen_at="T")
    rec = make_run("r1", "2026-01-01T00:00:00+00:00")
    module = rec.modules[0].model_copy(update={"findings": tuple(found)})
    store = Store(isolated_home)
    store.save_run(rec.model_copy(update={"modules": (module,)}))
    store.check_integrity()
    blob = b"".join(p.read_bytes() for p in isolated_home.iterdir() if p.is_file())
    assert secret.encode() not in blob
