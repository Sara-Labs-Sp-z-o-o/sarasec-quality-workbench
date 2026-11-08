"""Read-only enforcement: detect any change to the target checkout during a run."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

# Non-executable tool caches only. Everything else, including .git, is verified.
DEFAULT_IGNORE = frozenset({".ruff_cache", ".mypy_cache", ".pytest_cache"})
# Large dependency trees are checked by path, size, mode and mtime rather than content.
METADATA_ONLY = frozenset({"node_modules", ".venv", "venv"})
MAX_FILES = 200_000
MAX_HASHED_TOTAL = 2 * 1024 * 1024 * 1024
_CHUNK = 1024 * 1024


class SnapshotError(Exception):
    pass


def _hash_file(path: Path, rel: str, digest: hashlib._Hash) -> int:
    total = 0
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(_CHUNK):
                total += len(chunk)
                digest.update(chunk)
    except OSError as exc:
        raise SnapshotError(f"cannot read {rel}: {exc.strerror}") from exc
    return total


def snapshot_tree(
    root: Path,
    *,
    ignore: frozenset[str] = DEFAULT_IGNORE,
    metadata_only: frozenset[str] = METADATA_ONLY,
) -> str:
    """Digest of paths, modes, sizes, mtimes and file contents under root.

    Content is hashed so a same-size edit with a restored mtime is still detected.
    ``.git`` is included. Dependency directories in ``metadata_only`` are compared by
    metadata instead of content. Symlinks are recorded, never followed. The function
    fails closed (SnapshotError) when the tree is too large or unreadable, so a run is
    never reported clean on a tree that could not be verified.
    """
    root = root.resolve()
    if not root.is_dir():
        raise SnapshotError(f"not a directory: {root}")
    digest = hashlib.sha256()
    count = 0
    hashed = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in ignore)
        base = Path(dirpath)
        meta_only = any(part in metadata_only for part in base.relative_to(root).parts)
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
            elif not meta_only:
                file_digest = hashlib.sha256()
                hashed += _hash_file(path, rel, file_digest)
                if hashed > MAX_HASHED_TOTAL:
                    raise SnapshotError("tree is too large to verify read-only")
                record += "\0" + file_digest.hexdigest()
            digest.update(record.encode("utf-8", "surrogateescape") + b"\n")
        for d in dirnames:
            digest.update(
                f"dir\0{(base / d).relative_to(root).as_posix()}\n".encode(
                    "utf-8", "surrogateescape"
                )
            )
    return digest.hexdigest()
