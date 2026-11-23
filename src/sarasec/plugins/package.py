"""Content digest of a local plugin package directory.

The digest covers relative paths, sizes and contents, not timestamps or permissions, so
the same package contents always produce the same digest. The supplied root is resolved
before hashing or copying, so a Windows junction used as the root selects its destination
directory. Within that directory, symlinks, Windows junctions and special files encountered
during traversal are refused. Python bytecode caches are excluded because importing a
package writes them.
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Collection
from pathlib import Path

DIGEST_PREFIX = "sha256:"
MAX_FILES = 10_000
MAX_TOTAL_BYTES = 256 * 1024 * 1024
_EXCLUDED_DIRS = frozenset({"__pycache__"})
_EXCLUDED_SUFFIXES = (".pyc", ".pyo")
_CHUNK = 1024 * 1024


class PackageError(Exception):
    pass


def is_digest(value: str) -> bool:
    hexpart = value.removeprefix(DIGEST_PREFIX)
    return (
        value.startswith(DIGEST_PREFIX)
        and len(hexpart) == 64
        and all(c in "0123456789abcdef" for c in hexpart)
    )


def package_digest(root: Path) -> str:
    """Digest the contents of the resolved package root."""
    return scan_package(root)[0]


def _entry_stat(path: Path, root: Path) -> os.stat_result:
    rel = path.relative_to(root).as_posix()
    try:
        st = path.lstat()
    except OSError as exc:
        raise PackageError(f"cannot stat {rel}: {exc.strerror}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise PackageError(f"plugin package contains a symlink: {rel}")
    if getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PackageError(f"plugin package contains a Windows reparse point: {rel}")
    return st


def copy_package(
    root: Path, dest: Path, *, max_files: int | None = None, max_bytes: int | None = None
) -> None:
    """Copy a package to ``dest`` without bytecode caches or sourceless bytecode.

    The digest ignores ``__pycache__`` and ``.pyc``/``.pyo`` files, so they are not part of
    what was reviewed; a copy made for execution must not carry them, or the interpreter
    could load code the digest never covered. The same file-count and size limits as the
    digest are enforced while copying (on the bytes actually read), so a package that grew
    since registration is refused before it can fill the disk. The source root is resolved
    first. Symlinks, Windows junctions and special files encountered inside the resolved
    tree are refused. Callers must digest ``dest`` afterwards.
    """
    file_limit = MAX_FILES if max_files is None else max_files
    byte_limit = MAX_TOTAL_BYTES if max_bytes is None else max_bytes
    try:
        root = root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise PackageError(f"cannot resolve plugin package {root}: {exc}") from exc
    if not root.is_dir():
        raise PackageError(f"plugin package is not a directory: {root}")
    count = 0
    total = 0

    def fail(exc: OSError) -> None:
        raise PackageError(f"cannot read plugin package: {exc.filename}: {exc.strerror}") from exc

    try:
        dest.mkdir(parents=True)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=fail):
            base = Path(dirpath)
            target = dest / base.relative_to(root)
            for d in dirnames:
                _entry_stat(base / d, root)
            dirnames[:] = sorted(d for d in dirnames if d not in _EXCLUDED_DIRS)
            for d in dirnames:
                count += 1
                if count > file_limit:
                    raise PackageError(f"plugin package has more than {file_limit} files")
                (target / d).mkdir()
            for name in sorted(filenames):
                if name.endswith(_EXCLUDED_SUFFIXES):
                    continue
                path = base / name
                rel = path.relative_to(root).as_posix()
                st = _entry_stat(path, root)
                if not stat.S_ISREG(st.st_mode):
                    raise PackageError(f"plugin package contains a special file: {rel}")
                count += 1
                if count > file_limit:
                    raise PackageError(f"plugin package has more than {file_limit} files")
                with path.open("rb") as src, (target / name).open("xb") as out:
                    while chunk := src.read(_CHUNK):
                        total += len(chunk)
                        if total > byte_limit:
                            raise PackageError("plugin package is too large to verify")
                        out.write(chunk)
    except OSError as exc:
        raise PackageError(f"cannot copy plugin package: {exc}") from exc


def scan_package(
    root: Path, capture: Collection[str] = (), capture_limit: int = MAX_TOTAL_BYTES
) -> tuple[str, dict[str, bytes]]:
    """Digest a package and return the bytes of selected files from the same read.

    The supplied root is resolved before the tree is walked.
    ``capture`` lists package-relative POSIX paths. Each captured file's bytes are exactly the
    bytes that went into the digest, so callers can parse them instead of re-reading the file
    and racing a concurrent change. A file larger than ``capture_limit`` is captured truncated
    to ``capture_limit + 1`` bytes, which is enough for the caller to detect and refuse it.
    """
    captured: dict[str, bytes] = {}
    try:
        root = root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise PackageError(f"cannot resolve plugin package {root}: {exc}") from exc
    if not root.is_dir():
        raise PackageError(f"plugin package is not a directory: {root}")
    digest = hashlib.sha256()
    count = 0
    total = 0

    def fail(exc: OSError) -> None:
        raise PackageError(f"cannot read plugin package: {exc.filename}: {exc.strerror}") from exc

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=fail):
        base = Path(dirpath)
        for d in dirnames:
            _entry_stat(base / d, root)
        dirnames[:] = sorted(d for d in dirnames if d not in _EXCLUDED_DIRS)
        for name in sorted(filenames):
            path = base / name
            rel = path.relative_to(root).as_posix()
            if name.endswith(_EXCLUDED_SUFFIXES):
                continue
            st = _entry_stat(path, root)
            if not stat.S_ISREG(st.st_mode):
                raise PackageError(f"plugin package contains a special file: {rel}")
            count += 1
            if count > MAX_FILES:
                raise PackageError(f"plugin package has more than {MAX_FILES} files")
            file_hash = hashlib.sha256()
            keep = bytearray() if rel in capture else None
            size = 0
            try:
                with path.open("rb") as handle:
                    while chunk := handle.read(_CHUNK):
                        total += len(chunk)
                        size += len(chunk)
                        if total > MAX_TOTAL_BYTES:
                            raise PackageError("plugin package is too large to verify")
                        file_hash.update(chunk)
                        if keep is not None and len(keep) <= capture_limit:
                            keep += chunk[: capture_limit + 1 - len(keep)]
            except OSError as exc:
                raise PackageError(f"cannot read {rel}: {exc.strerror}") from exc
            if keep is not None:
                captured[rel] = bytes(keep)
            # Record the size actually read, not the earlier stat(): the file may have changed.
            record = f"{rel}\0{size}\0{file_hash.hexdigest()}\n"
            digest.update(record.encode("utf-8", "surrogateescape"))
    return DIGEST_PREFIX + digest.hexdigest(), captured
