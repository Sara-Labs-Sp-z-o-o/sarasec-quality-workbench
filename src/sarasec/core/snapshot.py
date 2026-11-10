"""Read-only enforcement: detect any change to the target checkout during a run."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

# Non-executable tool caches only. Everything else, including .git, is verified.
DEFAULT_IGNORE = frozenset({".ruff_cache", ".mypy_cache", ".pytest_cache"})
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
) -> str:
    """Digest of paths, modes, sizes, mtimes and file contents under root.

    Content is hashed so a same-size edit with a restored mtime is still detected.
    ``.git`` and dependency directories are included. Special files (pipes, sockets, devices)
    are refused rather than opened, since reading one can block forever. Symlinks, including
    links to directories, are recorded by target and never followed. The function fails closed
    (SnapshotError) when the tree is too large or unreadable, so a run is never reported
    clean on a tree that could not be verified.
    """
    root = root.resolve()
    if not root.is_dir():
        raise SnapshotError(f"not a directory: {root}")
    digest = hashlib.sha256()
    count = 0
    hashed = 0

    def fail(exc: OSError) -> None:
        name = exc.filename if isinstance(exc.filename, str) else str(root)
        raise SnapshotError(f"cannot traverse {name}: {exc.strerror}") from exc

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=fail):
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
            if not stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                raise SnapshotError(f"cannot verify special file {rel} (pipe, socket or device)")
            record = f"{rel}\0{st.st_size}\0{st.st_mtime_ns}\0{st.st_mode}"
            if path.is_symlink():
                record += f"\0->{os.readlink(path)}"
            else:
                file_digest = hashlib.sha256()
                hashed += _hash_file(path, rel, file_digest)
                if hashed > MAX_HASHED_TOTAL:
                    raise SnapshotError("tree is too large to verify read-only")
                record += "\0" + file_digest.hexdigest()
            digest.update(record.encode("utf-8", "surrogateescape") + b"\n")
        for d in dirnames:
            dpath = base / d
            record = f"dir\0{dpath.relative_to(root).as_posix()}"
            if dpath.is_symlink():
                record += f"\0->{os.readlink(dpath)}"
            digest.update(record.encode("utf-8", "surrogateescape") + b"\n")
    return digest.hexdigest()
