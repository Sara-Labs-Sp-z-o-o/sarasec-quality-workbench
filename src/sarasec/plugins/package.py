"""Content digest of a local plugin package directory.

The digest covers relative paths, sizes and contents, not timestamps or permissions, so
the same package contents always produce the same digest. Symlinks and special files
are refused: a package must be self-contained. Python bytecode caches are excluded
because importing a package writes them.
"""

from __future__ import annotations

import hashlib
import os
import shutil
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
    return scan_package(root)[0]


def copy_package(root: Path, dest: Path) -> None:
    """Copy a package to ``dest`` without bytecode caches or sourceless bytecode.

    The digest ignores ``__pycache__`` and ``.pyc``/``.pyo`` files, so they are not part of
    what was reviewed; a copy made for execution must not carry them, or the interpreter
    could load code the digest never covered. Symlinks are copied as links so that the
    caller's digest of the copy refuses them. Callers must digest ``dest`` afterwards.
    """
    try:
        shutil.copytree(
            root,
            dest,
            symlinks=True,
            ignore=shutil.ignore_patterns(*_EXCLUDED_DIRS, *(f"*{s}" for s in _EXCLUDED_SUFFIXES)),
        )
    except (OSError, shutil.Error) as exc:
        raise PackageError(f"cannot copy plugin package: {exc}") from exc


def scan_package(
    root: Path, capture: Collection[str] = (), capture_limit: int = MAX_TOTAL_BYTES
) -> tuple[str, dict[str, bytes]]:
    """Digest a package and return the bytes of selected files from the same read.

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
        for d in list(dirnames):
            if (base / d).is_symlink():
                rel = (base / d).relative_to(root).as_posix()
                raise PackageError(f"plugin package contains a symlink: {rel}")
        dirnames[:] = sorted(d for d in dirnames if d not in _EXCLUDED_DIRS)
        for name in sorted(filenames):
            path = base / name
            rel = path.relative_to(root).as_posix()
            if name.endswith(_EXCLUDED_SUFFIXES):
                continue
            try:
                st = path.lstat()
            except OSError as exc:
                raise PackageError(f"cannot stat {rel}: {exc.strerror}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise PackageError(f"plugin package contains a symlink: {rel}")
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
