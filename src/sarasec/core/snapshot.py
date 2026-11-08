"""Read-only enforcement: detect any change to the target checkout during a run."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

DEFAULT_IGNORE = frozenset(
    {".git", ".ruff_cache", ".mypy_cache", ".pytest_cache", "__pycache__", "node_modules", ".venv"}
)
MAX_FILES = 200_000
MAX_HASHED_BYTES = 8 * 1024 * 1024


class SnapshotError(Exception):
    pass


def snapshot_tree(
    root: Path, *, ignore: frozenset[str] = DEFAULT_IGNORE, content: bool = False
) -> str:
    """Digest of paths, sizes, mtimes (and optionally contents) under root.

    Symlinks are recorded, never followed. Fails closed if the tree is too large.
    """
    root = root.resolve()
    if not root.is_dir():
        raise SnapshotError(f"not a directory: {root}")
    digest = hashlib.sha256()
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in ignore)
        base = Path(dirpath)
        for name in sorted(filenames):
            count += 1
            if count > MAX_FILES:
                raise SnapshotError(f"tree exceeds {MAX_FILES} files; cannot verify read-only")
            path = base / name
            rel = path.relative_to(root).as_posix()
            try:
                st = path.lstat()
            except OSError as exc:
                raise SnapshotError(f"cannot stat {rel}: {exc.strerror}") from exc
            record = f"{rel}\0{st.st_size}\0{st.st_mtime_ns}\0{st.st_mode}"
            if path.is_symlink():
                record += f"\0->{os.readlink(path)}"
            elif content and st.st_size <= MAX_HASHED_BYTES:
                try:
                    record += "\0" + hashlib.sha256(path.read_bytes()).hexdigest()
                except OSError as exc:
                    raise SnapshotError(f"cannot read {rel}: {exc.strerror}") from exc
            digest.update(record.encode("utf-8", "surrogateescape") + b"\n")
        for d in dirnames:
            digest.update(
                f"dir\0{(base / d).relative_to(root).as_posix()}\n".encode(
                    "utf-8", "surrogateescape"
                )
            )
    return digest.hexdigest()
