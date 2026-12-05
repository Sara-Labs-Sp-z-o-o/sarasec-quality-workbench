from __future__ import annotations

import os
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from sarasec.core.snapshot import SnapshotError, snapshot_tree
from sarasec.core.winstage import _hardlink_staging_message, copy_checkout
from sarasec.plugins.package import PackageError, copy_package, package_digest


def make(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.py").write_text("x = 1\n")
    (root / ".git").mkdir()
    (root / ".git" / "HEAD").write_text("ref")
    return root


def test_stable_when_unchanged(tmp_path: Path) -> None:
    root = make(tmp_path)
    assert snapshot_tree(root) == snapshot_tree(root)


def test_detects_edit_add_delete(tmp_path: Path) -> None:
    root = make(tmp_path)
    base = snapshot_tree(root)
    (root / "src" / "a.py").write_text("x = 2\n")
    edited = snapshot_tree(root)
    assert edited != base
    (root / "new.txt").write_text("n")
    assert snapshot_tree(root) != edited
    (root / "new.txt").unlink()
    (root / "src" / "a.py").unlink()
    assert snapshot_tree(root) != base


def test_same_size_content_edit_with_restored_mtime_is_detected(tmp_path: Path) -> None:
    root = make(tmp_path)
    f = root / "src" / "a.py"
    st = f.stat()
    base = snapshot_tree(root)
    f.write_text("x = 9\n")
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert snapshot_tree(root) != base


def test_git_directory_changes_are_detected(tmp_path: Path) -> None:
    root = make(tmp_path)
    (root / ".git" / "config").write_text("[core]\n")
    base = snapshot_tree(root)
    (root / ".git" / "config").write_text("[core]\nhooksPath = x\n")
    assert snapshot_tree(root) != base


def test_dependency_directory_same_size_edit_with_restored_mtime_is_detected(
    tmp_path: Path,
) -> None:
    root = make(tmp_path)
    (root / "node_modules" / "pkg").mkdir(parents=True)
    f = root / "node_modules" / "pkg" / "index.js"
    f.write_text("aaaa")
    st = f.stat()
    base = snapshot_tree(root)
    f.write_text("bbbb")
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert snapshot_tree(root) != base


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_retargeted_directory_symlink_is_detected(tmp_path: Path) -> None:
    root = make(tmp_path)
    (root / "one").mkdir()
    (root / "two").mkdir()
    link = root / "link"
    link.symlink_to(root / "one", target_is_directory=True)
    base = snapshot_tree(root)
    link.unlink()
    link.symlink_to(root / "two", target_is_directory=True)
    assert snapshot_tree(root) != base


def test_tool_caches_are_ignored(tmp_path: Path) -> None:
    root = make(tmp_path)
    base = snapshot_tree(root)
    (root / ".ruff_cache").mkdir()
    (root / ".ruff_cache" / "x").write_text("c")
    assert snapshot_tree(root) == base


def test_nested_cache_named_directories_are_verified(tmp_path: Path) -> None:
    root = make(tmp_path)
    (root / "src" / ".pytest_cache").mkdir()
    (root / "src" / ".pytest_cache" / "payload.py").write_text("a = 1\n")
    base = snapshot_tree(root)
    (root / "src" / ".pytest_cache" / "payload.py").write_text("a = 2\n")
    assert snapshot_tree(root) != base


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_directory_mode_change_is_detected(tmp_path: Path) -> None:
    root = make(tmp_path)
    base = snapshot_tree(root)
    (root / "src").chmod(0o777)
    assert snapshot_tree(root) != base


def test_too_large_to_verify_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = make(tmp_path)
    monkeypatch.setattr("sarasec.core.snapshot.MAX_HASHED_TOTAL", 1)
    with pytest.raises(SnapshotError):
        snapshot_tree(root)


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="permission bits are not enforced on Windows or for root",
)
def test_unreadable_directory_fails_closed(tmp_path: Path) -> None:
    root = make(tmp_path)
    locked = root / "src" / "locked"
    locked.mkdir()
    (locked / "secret.py").write_text("x")
    locked.chmod(0)
    try:
        with pytest.raises(SnapshotError, match="locked"):
            snapshot_tree(root)
    finally:
        locked.chmod(0o755)


def test_special_files_fail_closed_without_blocking(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("FIFOs are POSIX only")
    root = make(tmp_path)
    os.mkfifo(root / "src" / "pipe")
    outcome: list[object] = []

    def run() -> None:
        try:
            outcome.append(snapshot_tree(root))
        except SnapshotError as exc:
            outcome.append(exc)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive(), "snapshot_tree blocked on a FIFO"
    assert isinstance(outcome[0], SnapshotError)
    assert "pipe" in str(outcome[0])


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_symlinks_are_recorded_not_followed(tmp_path: Path) -> None:
    root = make(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "big.txt").write_text("data")
    (root / "link").symlink_to(outside)
    base = snapshot_tree(root)
    (outside / "big.txt").write_text("changed outside the target")
    assert snapshot_tree(root) == base


def test_not_a_directory(tmp_path: Path) -> None:
    with pytest.raises(SnapshotError):
        snapshot_tree(tmp_path / "missing")


@contextmanager
def _junction(link: Path, target: Path) -> Iterator[None]:
    command = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
    result = subprocess.run(
        [str(command), "/d", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    try:
        assert link.is_junction()
        yield
    finally:
        link.rmdir()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows NTFS directory junction")
def test_windows_walks_accept_a_junction_as_the_root(tmp_path: Path) -> None:
    root = make(tmp_path)
    link = tmp_path / "input"
    with _junction(link, root):
        assert snapshot_tree(link) == snapshot_tree(root)
        expected_package_digest = package_digest(root)
        assert package_digest(link) == expected_package_digest
        stage = tmp_path / "stage"
        copy_package(link, stage)
        assert package_digest(stage) == expected_package_digest
        assert (stage / "src" / "a.py").read_bytes() == (root / "src" / "a.py").read_bytes()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows NTFS directory junction")
def test_windows_walks_refuse_a_junction_inside_the_tree(tmp_path: Path) -> None:
    root = make(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "fixture.txt").write_bytes(b"outside the tree")
    with _junction(root / "src" / "junction", outside):
        with pytest.raises(SnapshotError, match=r"Windows junction .*src/junction"):
            snapshot_tree(root)
        with pytest.raises(PackageError, match="Windows reparse point: src/junction"):
            package_digest(root)
        with pytest.raises(PackageError, match="Windows reparse point: src/junction"):
            copy_package(root, tmp_path / "stage")

        with pytest.raises(OSError, match=r"junctions are unsupported .*src/junction"):
            copy_checkout(root.resolve(), tmp_path / "staged-checkout", lambda: None)


@pytest.mark.parametrize(
    ("relative", "hint"),
    [
        ("packages/demo/.VENV/Lib/module.py", "UV_LINK_MODE=copy"),
        ("node_modules/.pnpm/package/index.js", "packageImportMethod: copy"),
        (".git/objects/ff/object", "git clone --no-hardlinks"),
        ("src/.venv", "Use ordinary file copies"),
    ],
)
def test_windows_hardlink_staging_message(relative: str, hint: str) -> None:
    message = _hardlink_staging_message(Path(relative))
    assert hint in message
    assert message.endswith(f"File: {relative}")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows checkout staging")
def test_windows_checkout_staging_refuses_a_hard_link(tmp_path: Path) -> None:
    root = make(tmp_path)
    source = tmp_path / "source.txt"
    source.write_bytes(b"outside the checkout")
    (root / ".venv").mkdir()
    os.link(source, root / ".venv" / "alias.txt")
    staged = tmp_path / "staged-checkout"
    with pytest.raises(OSError, match=r"hard-linked file.*UV_LINK_MODE=copy.*\.venv/alias.txt"):
        copy_checkout(root.resolve(), staged, lambda: None)
    assert not (staged / ".venv" / "alias.txt").exists()
