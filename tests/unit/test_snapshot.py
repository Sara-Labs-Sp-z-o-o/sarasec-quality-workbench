from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from sarasec.core.snapshot import SnapshotError, snapshot_tree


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


@pytest.mark.parametrize("content", [False, True])
def test_detects_edit_add_delete(tmp_path: Path, content: bool) -> None:
    root = make(tmp_path)
    base = snapshot_tree(root, content=content)
    (root / "src" / "a.py").write_text("x = 2\n")
    edited = snapshot_tree(root, content=content)
    assert edited != base
    (root / "new.txt").write_text("n")
    assert snapshot_tree(root, content=content) != edited
    (root / "new.txt").unlink()
    (root / "src" / "a.py").unlink()
    assert snapshot_tree(root, content=content) != base


def test_same_size_content_edit_detected_with_content_hash(tmp_path: Path) -> None:
    root = make(tmp_path)
    f = root / "src" / "a.py"
    st = f.stat()
    base = snapshot_tree(root, content=True)
    f.write_text("x = 9\n")
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert snapshot_tree(root, content=True) != base


def test_ignored_dirs_do_not_matter(tmp_path: Path) -> None:
    root = make(tmp_path)
    base = snapshot_tree(root)
    (root / ".git" / "HEAD").write_text("changed")
    (root / "__pycache__").mkdir()
    (root / "__pycache__" / "x.pyc").write_text("c")
    assert snapshot_tree(root) == base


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
