from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sarasec import __version__
from sarasec.cli.app import app

runner = CliRunner()


def test_version() -> None:
    command = runner.invoke(app, ["version"])
    option = runner.invoke(app, ["--version"])
    assert command.exit_code == option.exit_code == 0
    assert command.output == option.output == f"{__version__}\n"


def test_validate_manifest(demo_manifest: Path) -> None:
    r = runner.invoke(app, ["config", "validate", "--manifest", str(demo_manifest)])
    assert r.exit_code == 0 and "demo-app" in r.output


def test_invalid_config_exits_3(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema_version: 1\nextra: 1\n", encoding="utf-8")
    r = runner.invoke(app, ["config", "validate", "--manifest", str(bad)])
    assert r.exit_code == 3


def test_register_list_plan_roundtrip(demo_manifest: Path) -> None:
    assert runner.invoke(app, ["targets", "add", str(demo_manifest)]).exit_code == 0
    listing = runner.invoke(app, ["targets", "list", "--json"])
    assert json.loads(listing.output)[0]["id"] == "demo-app"
    a = runner.invoke(app, ["plan", "--target", "demo-app", "--profile", "fast", "--json"])
    b = runner.invoke(app, ["plan", "--target", "demo-app", "--profile", "fast", "--json"])
    assert a.exit_code == 0 and a.output == b.output
    assert json.loads(a.output)["profile"] == "fast"


def test_plan_accepts_repo_without_using_the_checkout(demo_manifest: Path, tmp_path: Path) -> None:
    args = ["plan", "--manifest", str(demo_manifest), "--json"]
    plain = runner.invoke(app, args)
    preview = runner.invoke(app, [*args, "--repo", str(tmp_path / "does not exist")])
    assert plain.exit_code == preview.exit_code == 0
    assert preview.output == plain.output


def test_plan_requires_exactly_one_selector(demo_manifest: Path) -> None:
    assert runner.invoke(app, ["plan"]).exit_code == 3
    r = runner.invoke(app, ["plan", "--target", "x", "--manifest", str(demo_manifest)])
    assert r.exit_code == 3


def test_unknown_target_and_no_execution() -> None:
    assert runner.invoke(app, ["plan", "--target", "ghost"]).exit_code == 3


def test_no_dry_run_is_refused(demo_manifest: Path) -> None:
    r = runner.invoke(app, ["plan", "--manifest", str(demo_manifest), "--no-dry-run"])
    assert r.exit_code == 3 and "sarasec run" in r.output


def test_plan_preview_distinguishes_missing_and_registered_adapters(demo_manifest: Path) -> None:
    args = ["plan", "--manifest", str(demo_manifest), "--profile", "fast"]
    unregistered = runner.invoke(app, args)
    assert unregistered.exit_code == 0
    ruff = next(line for line in unregistered.output.splitlines() if "quality.ruff" in line)
    assert "planned  adapter missing" in ruff

    installed = runner.invoke(app, ["plugins", "bundle", "add"])
    assert installed.exit_code == 0, installed.output
    registered = runner.invoke(app, args)
    assert registered.exit_code == 0
    ruff = next(line for line in registered.output.splitlines() if "quality.ruff" in line)
    assert "planned  adapter registered" in ruff


def test_modules_lists_everything() -> None:
    r = runner.invoke(app, ["config", "modules"])
    assert "security.dast" in r.output and "signals.posthog" in r.output


def test_run_without_adapters_is_incomplete_exit_2(demo_manifest: Path, tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n")
    r = runner.invoke(
        app, ["run", "--manifest", str(demo_manifest), "--repo", str(repo), "--profile", "fast"]
    )
    assert r.exit_code == 2
    assert "no adapter installed" in r.output
    assert (repo / "a.py").read_text() == "x = 1\n"
    assert sorted(p.name for p in repo.iterdir()) == ["a.py"]


def test_run_is_stored_and_listed(demo_manifest: Path, tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    assert runner.invoke(app, ["targets", "add", str(demo_manifest)]).exit_code == 0
    r = runner.invoke(app, ["run", "--target", "demo-app", "--repo", str(repo), "--json"])
    assert r.exit_code == 2
    run_id = json.loads(r.output)["run_id"]
    listing = runner.invoke(app, ["runs", "list", "--target", "demo-app"])
    assert run_id in listing.output and "incomplete" in listing.output
    shown = runner.invoke(app, ["runs", "show", run_id, "--json"])
    assert json.loads(shown.output)["run_id"] == run_id
    assert runner.invoke(app, ["runs", "show", "nope"]).exit_code == 3


def test_run_rejects_missing_repo(demo_manifest: Path, tmp_path: Path) -> None:
    r = runner.invoke(
        app, ["run", "--manifest", str(demo_manifest), "--repo", str(tmp_path / "absent")]
    )
    assert r.exit_code == 3


def test_prune_previews_removal_and_preserves_active_runs() -> None:
    from policy_support import module, record, sealed

    from sarasec.core.store import Store

    store = Store()
    for target in ("demo-app", "other-app"):
        for name in ("a", "b"):
            run = record(module(), target=target).model_copy(update={"run_id": f"{target}-{name}"})
            store.save_run(sealed(run))
    store.begin_run("active-old", "demo-app", "2020-01-01T00:00:00+00:00")
    store.begin_run("active-new", "demo-app", "2030-01-01T00:00:00+00:00")

    args = ["runs", "prune", "--target", "demo-app", "--keep", "1"]
    preview = runner.invoke(app, args)
    assert preview.exit_code == 0 and "Would remove 1 local run." in preview.output
    assert len(store.list_runs()) == 6

    result = runner.invoke(app, [*args, "--apply"])
    assert result.exit_code == 0 and "Removed 1 local run." in result.output
    assert [run_id for run_id, *_ in store.list_runs("demo-app")] == [
        "active-new",
        "demo-app-a",
        "active-old",
    ]
    assert len(store.list_runs("other-app")) == 2
    assert "Removed 0 local runs." in runner.invoke(app, [*args, "--apply"]).output
    assert (
        "Would remove 1 local run." in runner.invoke(app, ["runs", "prune", "--keep", "1"]).output
    )


def test_state_check_reports_missing_and_invalid_state_without_rewriting_it() -> None:
    from sarasec.core.store import Store

    path = Store().path
    missing = runner.invoke(app, ["state", "check"])
    assert missing.exit_code == 3 and "No local state database" in missing.output
    assert not path.exists()

    path.parent.mkdir(parents=True)
    path.touch()
    uninitialized = runner.invoke(app, ["state", "check"])
    assert uninitialized.exit_code == 3 and "Unsupported local state schema" in uninitialized.output
    assert path.stat().st_size == 0

    original = b"synthetic corrupt database"
    path.write_bytes(original)
    invalid = runner.invoke(app, ["state", "check"])
    assert invalid.exit_code == 3 and "Cannot check local state" in invalid.output
    assert path.read_bytes() == original


def test_state_check_accepts_a_named_backup_without_opening_active_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sarasec.core.store import Store

    store = Store()
    store.list_targets()
    backup = tmp_path / "state #copy.db"
    store.backup(backup)
    original = backup.read_bytes()

    unused_home = tmp_path / "unused"
    monkeypatch.setenv("SARASEC_HOME", str(unused_home))
    result = runner.invoke(app, ["state", "check", "--database", str(backup)])
    assert result.exit_code == 0 and "integrity check passed" in result.output
    assert not unused_home.exists()
    assert backup.read_bytes() == original

    missing = tmp_path / "missing.sqlite"
    result = runner.invoke(app, ["state", "check", "--database", str(missing)])
    assert result.exit_code == 3 and "No state database file" in result.output
    assert not missing.exists()
    assert not unused_home.exists()


def test_state_check_reports_failed_home_expansion() -> None:
    result = runner.invoke(
        app, ["state", "check", "--database", "~sarasec-unknown-home-user/backup.db"]
    )
    assert result.exit_code == 3 and "Cannot check local state" in result.output


def test_state_check_verifies_foreign_key_references() -> None:
    import sqlite3
    from contextlib import closing

    from sarasec.core.store import Store

    store = Store()
    store.list_targets()
    healthy = runner.invoke(app, ["state", "check"])
    assert healthy.exit_code == 0 and "integrity check passed" in healthy.output

    with closing(sqlite3.connect(store.path)) as conn, conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute(
            "INSERT INTO module_results (run_id, key, status, duration_ms) VALUES (?, ?, ?, ?)",
            ("missing-run", "quality.ruff", "passed", 0),
        )
    orphan = runner.invoke(app, ["state", "check"])
    assert orphan.exit_code == 3 and "integrity check failed" in orphan.output

    with closing(sqlite3.connect(store.path)) as conn, conn:
        conn.execute("DROP TABLE module_results")
        conn.execute(
            "CREATE TABLE module_results (run_id TEXT NOT NULL, key TEXT NOT NULL, "
            "status TEXT NOT NULL, reason TEXT, duration_ms INTEGER NOT NULL, "
            "PRIMARY KEY (run_id, key))"
        )
    missing_key = runner.invoke(app, ["state", "check"])
    assert missing_key.exit_code == 3 and "missing required" in missing_key.output


def test_state_check_matches_required_objects_to_the_recorded_version() -> None:
    import sqlite3
    from contextlib import closing

    from sarasec.core.store import MIGRATIONS, Store, migrate

    path = Store().path
    path.parent.mkdir(parents=True)
    with closing(sqlite3.connect(path)) as conn:
        migrate(conn, MIGRATIONS[:1])
    assert runner.invoke(app, ["state", "check"]).exit_code == 0
    with closing(sqlite3.connect(path)) as conn, conn:
        assert conn.execute("PRAGMA user_version").fetchone() == (1,)
        conn.execute("DROP TABLE targets")
    incomplete = runner.invoke(app, ["state", "check"])
    assert incomplete.exit_code == 3 and "missing required objects" in incomplete.output

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(
            "CREATE TABLE targets (id TEXT, repository TEXT NOT NULL, manifest_path TEXT NOT NULL, "
            "manifest_digest TEXT NOT NULL, registered_at TEXT NOT NULL)"
        )
    missing_primary_key = runner.invoke(app, ["state", "check"])
    assert missing_primary_key.exit_code == 3 and "missing required" in missing_primary_key.output

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DROP TABLE targets")
        conn.execute(
            "CREATE TABLE targets (id INTEGER PRIMARY KEY, repository TEXT NOT NULL, "
            "manifest_path TEXT NOT NULL, manifest_digest TEXT NOT NULL, "
            "registered_at TEXT NOT NULL)"
        )
    wrong_type = runner.invoke(app, ["state", "check"])
    assert wrong_type.exit_code == 3 and "missing required" in wrong_type.output


def test_state_backup_includes_live_wal_and_refuses_overwrite(tmp_path: Path) -> None:
    import sqlite3
    from contextlib import closing

    from sarasec.core.store import Store

    store = Store()
    store.list_targets()
    out = tmp_path / "backups" / "state copy.db"
    with closing(sqlite3.connect(store.path)) as writer:
        writer.execute("PRAGMA wal_autocheckpoint = 0")
        insert = "INSERT INTO targets VALUES (?, ?, ?, ?, ?)"
        metadata = ("o/r", "manifest.yaml", "digest", "2026-01-01T00:00:00+00:00")
        writer.execute(insert, ("live-target", *metadata))
        writer.commit()
        writer.execute(insert, ("uncommitted-target", *metadata))
        result = runner.invoke(app, ["state", "backup", "--out", str(out)])
        assert result.exit_code == 0 and "Saved local state backup" in result.output

    with closing(sqlite3.connect(out)) as backup:
        assert backup.execute("SELECT id FROM targets").fetchall() == [("live-target",)]
        assert backup.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    snapshot = out.read_bytes()
    refused = runner.invoke(app, ["state", "backup", "--out", str(out)])
    assert refused.exit_code == 3 and "already exists" in refused.output
    assert out.read_bytes() == snapshot
    assert list(out.parent.iterdir()) == [out]


@pytest.mark.parametrize("suffix", ["-journal", "-wal", "-shm"])
def test_state_backup_refuses_existing_sidecar(tmp_path: Path, suffix: str) -> None:
    from sarasec.core.store import Store

    Store().list_targets()
    out = tmp_path / "backup.db"
    sidecar = tmp_path / f"backup.db{suffix}"
    sidecar.write_bytes(b"synthetic old SQLite bookkeeping")
    result = runner.invoke(app, ["state", "backup", "--out", str(out)])
    assert result.exit_code == 3 and "sidecar already exists" in result.output
    assert not out.exists()
    assert sidecar.read_bytes() == b"synthetic old SQLite bookkeeping"


def test_state_backup_refuses_its_sources_journal_filename() -> None:
    from sarasec.core.store import Store

    store = Store()
    store.list_targets()
    out = store.path.with_name(f"{store.path.name}-journal")
    result = runner.invoke(app, ["state", "backup", "--out", str(out)])
    assert result.exit_code == 3 and "reserved for a local SQLite sidecar" in result.output
    assert not out.exists()


def test_state_backup_leaves_no_destination_when_source_is_invalid(tmp_path: Path) -> None:
    from sarasec.core.store import Store

    store = Store()
    store.home.mkdir(parents=True)
    store.path.write_bytes(b"synthetic corrupt state")
    out = tmp_path / "backup.db"
    result = runner.invoke(app, ["state", "backup", "--out", str(out)])
    assert result.exit_code == 3 and "Cannot back up local state" in result.output
    assert not out.exists()


def test_run_with_everything_disabled_is_incomplete(tmp_path: Path) -> None:
    m = tmp_path / "m.yaml"
    m.write_text(
        "schema_version: 1\ntarget: {id: t1, repository: o/r, languages: [python]}\n"
        "profiles: {none: [security.dast]}\n",
        encoding="utf-8",
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    r = runner.invoke(app, ["run", "--manifest", str(m), "--repo", str(repo), "--profile", "none"])
    assert r.exit_code == 2  # nothing was verified, so the run cannot pass


def test_targets_list_neutralizes_a_hostile_manifest_path() -> None:
    from sarasec.core.store import Store

    hostile = Path("/work/d\x1b[2Jir\nforged\trow/sarasec.yaml")
    Store().register_target("demo-app", "https://example.org/demo", hostile, "a" * 64)
    out = runner.invoke(app, ["targets", "list"]).output
    assert "\x1b" not in out
    (line,) = out.splitlines()
    assert line.split("\t")[:3] == ["demo-app", "https://example.org/demo", "a" * 12]
    assert line.count("\t") == 3, "only the separators the command wrote"
    expected = (
        str(hostile).replace("\x1b", "\ufffd").replace("\n", "\ufffd").replace("\t", "\ufffd")
    )
    assert line.split("\t")[3] == expected


def test_runs_list_neutralizes_stored_fields_and_keeps_columns() -> None:
    from contextlib import closing

    from sarasec.core.store import Store

    store = Store()
    with closing(store._connect()) as conn:
        conn.execute(
            "INSERT INTO runs (run_id, target_id, status, started_at) VALUES (?, ?, ?, ?)",
            ("run\x1b[31m1", "demo\tapp", "in\ncomplete\u202e", "2026-01-01T00:00:00+00:00"),
        )
    out = runner.invoke(app, ["runs", "list"]).output
    assert "\x1b" not in out and "\u202e" not in out
    (line,) = out.splitlines()
    assert line.split("\t") == [
        "run\ufffd[31m1",
        "demo\ufffdapp",
        "in\ufffdcomplete\ufffd",
        "2026-01-01T00:00:00+00:00",
    ]


def test_run_output_neutralizes_stored_text(
    demo_manifest: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from sarasec.cli.app import _print_run
    from sarasec.findings.models import RunRecord

    repo = tmp_path / "repo"
    repo.mkdir()
    assert runner.invoke(app, ["targets", "add", str(demo_manifest)]).exit_code == 0
    stored = json.loads(
        runner.invoke(app, ["run", "--target", "demo-app", "--repo", str(repo), "--json"]).output
    )
    stored["profile"] = "fa\x1b[2Jst"
    stored["modules"][0]["key"] = "quality.ru\x1b]0;x\x07ff"
    stored["modules"][0]["reason"] = "line\nforged"
    stored["verdict"] = {
        "status": "policy_failed",
        "exit_code": 1,
        "policy_digest": "d" * 64,
        "evaluated_on": "2026-01-01",
        "baseline": {"state": "none"},
        "verdict_digest": "e" * 64,
        "blocking": [
            {
                "module": "quality.ruff\x1b[31m",
                "finding_id": "f1",
                "fingerprint": "p" * 64,
                "rule_id": "E501\x1b[0m",
                "path": "src/a\nb.py",
                "severity": "high",
                "relation": "new",
                "reason": "new finding\x1b[2J at or above the gate threshold",
            }
        ],
        "waivers": [
            {
                "id": "w\x1b[1m1",
                "module": "quality.ruff",
                "state": "expired",
                "matched": 0,
                "approver": "someone",
                "expires": "2026-01-01\x1b[0m",
            }
        ],
    }
    _print_run(RunRecord.model_validate(stored))
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out
    assert "forged" in out and "BLOCKS quality.ruff�[31m E501�[0m src/a�b.py" in out
    assert all(not line.startswith("forged") for line in out.splitlines())


def test_the_run_summary_shows_the_caveat_of_a_passing_module(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from policy_support import module, record

    from sarasec.cli.app import _print_run
    from sarasec.findings.models import Coverage

    caveat = "best effort on macOS"
    run = record(
        module("quality.mutation_smoke").model_copy(
            update={"coverage": Coverage(analyzed=4, unit="mutants", detail=caveat)}
        )
    )
    _print_run(run)
    assert caveat in capsys.readouterr().out
