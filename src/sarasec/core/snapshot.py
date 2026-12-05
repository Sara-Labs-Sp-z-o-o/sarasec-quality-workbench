"""Read-only enforcement: detect any change to the target checkout during a run."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

# Non-executable tool caches at the repository root only. Everything else, including .git,
# is verified.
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


def _check_reparse_point(st: os.stat_result, rel: str) -> None:
    attributes = getattr(st, "st_file_attributes", 0)
    if attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT and not stat.S_ISLNK(st.st_mode):
        raise SnapshotError(
            "cannot verify Windows junction or other unsupported reparse point "
            f"inside the target. Entry: {rel}"
        )


def snapshot_tree(
    root: Path,
    *,
    ignore: frozenset[str] = DEFAULT_IGNORE,
) -> str:
    """Digest of paths, modes, sizes, mtimes and file contents under root.

    The supplied root is resolved before verification. A Windows junction used as the
    root selects its destination directory. Within the resolved tree, Windows directory
    junctions encountered during verification are refused and symlinks are recorded by
    target without following them.

    Content is hashed so a same-size edit with a restored mtime is still detected.
    The snapshot includes ``.git`` and dependency directories. Special files (pipes, sockets,
    devices) are refused because reading one can block forever. The function raises
    SnapshotError when it cannot verify the tree.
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
        base = Path(dirpath)
        # Ignored names apply at the repository root only: a nested '.pytest_cache' is
        # ordinary content a hostile repository could use to hide a modification.
        at_root = base == root
        dirnames[:] = sorted(d for d in dirnames if not (at_root and d in ignore))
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
            _check_reparse_point(st, rel)
            if not stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                raise SnapshotError(f"cannot verify special file {rel} (pipe, socket or device)")
            record = f"{rel}\0{st.st_size}\0{st.st_mtime_ns}\0{st.st_mode}"
            if stat.S_ISLNK(st.st_mode):
                try:
                    record += f"\0->{os.readlink(path)}"
                except OSError as exc:
                    raise SnapshotError(f"cannot read link {rel}: {exc.strerror}") from exc
            else:
                file_digest = hashlib.sha256()
                hashed += _hash_file(path, rel, file_digest)
                if hashed > MAX_HASHED_TOTAL:
                    raise SnapshotError("tree is too large to verify read-only")
                record += "\0" + file_digest.hexdigest()
            digest.update(record.encode("utf-8", "surrogateescape") + b"\n")
        for d in dirnames:
            dpath = base / d
            rel = dpath.relative_to(root).as_posix()
            try:
                st = dpath.lstat()
                link = os.readlink(dpath) if stat.S_ISLNK(st.st_mode) else None
            except OSError as exc:
                raise SnapshotError(f"cannot stat {rel}: {exc.strerror}") from exc
            _check_reparse_point(st, rel)
            record = f"dir\0{rel}\0{st.st_mode}"
            if link is not None:
                record += f"\0->{link}"
            digest.update(record.encode("utf-8", "surrogateescape") + b"\n")
    return digest.hexdigest()
