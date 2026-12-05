"""Read-only inputs for the offline Windows bundle runner."""

from __future__ import annotations

import os
import shutil
import stat
import sys
import sysconfig
import tomllib
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from typing import IO

from sarasec.core.snapshot import DEFAULT_IGNORE, MAX_FILES, MAX_HASHED_TOTAL
from sarasec.core.winappcontainer import AppContainer

_MAX_ANCESTOR_PYPROJECT_BYTES = 1024 * 1024

_HARDLINK_RECOVERY = {
    ".venv": "Recreate .venv with UV_LINK_MODE=copy.",
    "node_modules": "Reinstall node_modules with pnpm packageImportMethod: copy.",
    ".git": "Copy .git objects with a fresh git clone --no-hardlinks.",
}


def _hardlink_staging_message(relative: Path) -> str:
    for directory in relative.parts[:-1]:
        if hint := _HARDLINK_RECOVERY.get(directory.casefold()):
            break
    else:
        hint = "Use ordinary file copies in the scan checkout."
    return f"cannot stage a hard-linked file. {hint} File: {relative.as_posix()}"


@dataclass(frozen=True)
class WindowsBundleCheck:
    """Host-selected entry point from a verified first-party package."""

    package: Path
    script: Path
    check_id: str


def outside_tool_config(checkout: Path, check_id: str) -> str | None:
    """Conservatively detect configuration outside the staged tree."""
    candidates: tuple[str, ...]
    if check_id == "ruff":
        name = "Ruff"
        candidates = (".ruff.toml", "ruff.toml", "pyproject.toml")
        user_files = [
            Path(directory) / "ruff" / candidate
            for variable in ("APPDATA", "XDG_CONFIG_HOME")
            if (directory := os.environ.get(variable))
            for candidate in candidates
        ]
    elif check_id == "mypy":
        name = "mypy"
        candidates = ("mypy.ini", ".mypy.ini", "pyproject.toml", "setup.cfg")
        home = Path.home()
        user_files = [home / ".config" / "mypy" / "config", home / ".mypy.ini"]
        if directory := os.environ.get("XDG_CONFIG_HOME"):
            user_files.append(Path(directory) / "mypy" / "config")
    else:
        return None

    paths = [parent / filename for parent in checkout.resolve().parents for filename in candidates]
    for path in (*paths, *user_files):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return f"cannot verify {name} configuration outside the checkout"
        if check_id == "ruff" and path.name == "pyproject.toml" and path not in user_files:
            try:
                if not stat.S_ISREG(info.st_mode) or (
                    getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                ):
                    raise OSError("expected an ordinary pyproject.toml file")
                with _open_ancestor_pyproject(path) as stream:
                    data = stream.read(_MAX_ANCESTOR_PYPROJECT_BYTES + 1)
                if len(data) > _MAX_ANCESTOR_PYPROJECT_BYTES:
                    raise ValueError("pyproject.toml exceeds the inspection size limit")
                config = tomllib.loads(data.decode("utf-8"))
                tool = config.get("tool", {})
                project = config.get("project", {})
                if not isinstance(tool, dict) or not isinstance(project, dict):
                    raise ValueError("expected tool and project tables")
                requires_python = "requires-python" in project or "requires_python" in project
                if "ruff" not in tool and not requires_python:
                    continue
            except (OSError, ValueError, RecursionError):
                return "cannot verify Ruff configuration outside the checkout"
        return f"{name} configuration outside the checkout may be inherited ({path.name})"
    return None


if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel.CreateFileW.restype = wintypes.HANDLE
    _kernel.GetFileType.argtypes = [wintypes.HANDLE]
    _kernel.GetFileType.restype = wintypes.DWORD
    _kernel.GetFileInformationByHandleEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _kernel.GetFileInformationByHandleEx.restype = wintypes.BOOL
    _kernel.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    _kernel.GetDriveTypeW.restype = wintypes.UINT
    _kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel.LocalFree.argtypes = [wintypes.LPVOID]
    _kernel.LocalFree.restype = wintypes.LPVOID
    _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPVOID),
        wintypes.LPVOID,
    ]
    _advapi.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPVOID]

    _INVALID_HANDLE = ctypes.c_void_p(-1).value
    _FILE_SHARE_READ = 1
    _OPEN_EXISTING = 3
    _BACKUP_SEMANTICS = 0x02000000
    _OPEN_REPARSE_POINT = 0x00200000
    _FILE_ATTRIBUTE_TAG_INFO = 9
    _FILE_TYPE_DISK = 1
    _DRIVE_FIXED = 3
    _GENERIC_READ = 0x80000000
    _FILE_LIST_DIRECTORY = 1
    _FILE_READ_ATTRIBUTES = 0x80
    _DIRECTORY_ACCESS = _FILE_LIST_DIRECTORY | _FILE_READ_ATTRIBUTES
    _PROTECTED_DACL = 0x80000004

    class _UnicodeString(ctypes.Structure):
        _fields_ = [
            ("length", wintypes.USHORT),
            ("maximum_length", wintypes.USHORT),
            ("buffer", wintypes.LPWSTR),
        ]

    class _ObjectAttributes(ctypes.Structure):
        _fields_ = [
            ("length", wintypes.ULONG),
            ("root", wintypes.HANDLE),
            ("name", ctypes.POINTER(_UnicodeString)),
            ("attributes", wintypes.ULONG),
            ("descriptor", wintypes.LPVOID),
            ("quality_of_service", wintypes.LPVOID),
        ]

    class _IoStatus(ctypes.Structure):
        _fields_ = [("status", wintypes.LPVOID), ("information", ctypes.c_size_t)]

    class _DirectoryEntry(ctypes.Structure):
        _fields_ = [
            ("next_entry", wintypes.DWORD),
            ("index", wintypes.DWORD),
            ("times_and_sizes", ctypes.c_int64 * 6),
            ("attributes", wintypes.DWORD),
            ("name_length", wintypes.DWORD),
            ("ea_size", wintypes.DWORD),
            ("short_name_length", ctypes.c_byte),
            ("short_name", wintypes.WCHAR * 12),
            ("file_id", ctypes.c_int64),
            ("name", wintypes.WCHAR * 1),
        ]

    _nt = ctypes.WinDLL("ntdll")
    _nt.NtOpenFile.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        wintypes.ULONG,
        ctypes.POINTER(_ObjectAttributes),
        ctypes.POINTER(_IoStatus),
        wintypes.ULONG,
        wintypes.ULONG,
    ]
    _nt.NtOpenFile.restype = ctypes.c_long
    _nt.RtlNtStatusToDosError.argtypes = [ctypes.c_long]
    _nt.RtlNtStatusToDosError.restype = wintypes.ULONG
    _SYNCHRONIZE = 0x00100000
    _SYNCHRONOUS_IO_NONALERT = 0x20
    _NON_DIRECTORY_FILE = 0x40
    _DONT_REPARSE = 0x1000
    _CASE_INSENSITIVE = 0x40
    _FILE_ID_BOTH_DIRECTORY_INFO = 10
    _ERROR_NO_MORE_FILES = 18

    def _validate(handle: int, path: Path, directory: bool) -> None:
        info = (wintypes.DWORD * 2)()
        if not _kernel.GetFileInformationByHandleEx(
            handle, _FILE_ATTRIBUTE_TAG_INFO, info, ctypes.sizeof(info)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        attributes = info[0]
        if attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError(f"cannot stage Windows reparse point: {path}")
        if (
            _kernel.GetFileType(handle) != _FILE_TYPE_DISK
            or bool(attributes & stat.FILE_ATTRIBUTE_DIRECTORY) != directory
        ):
            raise OSError(f"unexpected Windows input type: {path}")

    @contextmanager
    def _volume(path: Path) -> Iterator[int]:
        handle = _kernel.CreateFileW(
            str(path),
            _DIRECTORY_ACCESS,
            _FILE_SHARE_READ,
            None,
            _OPEN_EXISTING,
            _BACKUP_SEMANTICS | _OPEN_REPARSE_POINT,
            None,
        )
        if handle is None or handle == _INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            _validate(handle, path, directory=True)
            yield handle
        finally:
            _kernel.CloseHandle(handle)

    def _open_child(
        parent: int, path: Path, *, directory: bool, case_insensitive: bool = False
    ) -> int:
        name = ctypes.create_unicode_buffer(path.name)
        length = len(path.name.encode("utf-16-le", errors="surrogatepass"))
        native_name = _UnicodeString(length, length + 2, ctypes.cast(name, wintypes.LPWSTR))
        attributes = _ObjectAttributes(
            ctypes.sizeof(_ObjectAttributes),
            parent,
            ctypes.pointer(native_name),
            _DONT_REPARSE | (_CASE_INSENSITIVE if case_insensitive else 0),
            None,
            None,
        )
        handle = wintypes.HANDLE()
        status = _nt.NtOpenFile(
            ctypes.byref(handle),
            _SYNCHRONIZE | (_DIRECTORY_ACCESS if directory else _GENERIC_READ),
            ctypes.byref(attributes),
            ctypes.byref(_IoStatus()),
            _FILE_SHARE_READ,
            _SYNCHRONOUS_IO_NONALERT
            | _OPEN_REPARSE_POINT
            | (0 if directory else _NON_DIRECTORY_FILE),
        )
        if status < 0:
            error = ctypes.WinError(_nt.RtlNtStatusToDosError(status))
            raise OSError(f"cannot open Windows input {path}: {error}") from error
        if handle.value is None:
            raise OSError(f"missing Windows input handle: {path}")
        try:
            _validate(handle.value, path, directory)
            return handle.value
        except BaseException:
            _kernel.CloseHandle(handle)
            raise

    @contextmanager
    def _directory(parent: int, path: Path) -> Iterator[int]:
        handle = _open_child(parent, path, directory=True)
        try:
            yield handle
        finally:
            _kernel.CloseHandle(handle)

    def _file(parent: int, path: Path, *, case_insensitive: bool = False) -> IO[bytes]:
        handle = _open_child(parent, path, directory=False, case_insensitive=case_insensitive)
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            _kernel.CloseHandle(handle)
            raise
        try:
            return os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            raise

    @contextmanager
    def _local_directory(path: Path) -> Iterator[int]:
        # Open each component relative to a held handle so path changes cannot redirect reads.
        if len(path.anchor) != 3 or _kernel.GetDriveTypeW(path.anchor) != _DRIVE_FIXED:
            raise OSError("Windows staging requires a checkout on a local fixed drive")
        with ExitStack() as ancestors:
            current = Path(path.anchor)
            handle = ancestors.enter_context(_volume(current))
            for component in path.parts[1:]:
                current /= component
                handle = ancestors.enter_context(_directory(handle, current))
            yield handle

    @contextmanager
    def _open_ancestor_pyproject(path: Path) -> Iterator[IO[bytes]]:
        with (
            _local_directory(path.parent) as parent,
            _file(parent, path, case_insensitive=True) as stream,
        ):
            yield stream

    def _entries(handle: int) -> Iterator[tuple[str, int]]:
        # The API resumes enumeration on this handle and returns aligned variable-size entries.
        buffer = (ctypes.c_uint64 * 8192)()
        base = ctypes.addressof(buffer)
        size = ctypes.sizeof(buffer)
        header_size = _DirectoryEntry.name.offset
        while _kernel.GetFileInformationByHandleEx(
            handle, _FILE_ID_BOTH_DIRECTORY_INFO, buffer, size
        ):
            offset = 0
            while True:
                entry = _DirectoryEntry.from_address(base + offset)
                end = entry.next_entry or size - offset
                if (
                    entry.name_length % 2
                    or header_size + entry.name_length > end
                    or offset + end > size
                ):
                    raise OSError("invalid Windows directory entry")
                name = ctypes.wstring_at(base + offset + header_size, entry.name_length // 2)
                if name not in (".", ".."):
                    yield name, entry.attributes
                if not entry.next_entry:
                    break
                offset += end
                if offset % 8 or offset + ctypes.sizeof(_DirectoryEntry) > size:
                    raise OSError("invalid Windows directory entry offset")
        if ctypes.get_last_error() != _ERROR_NO_MORE_FILES:
            raise ctypes.WinError(ctypes.get_last_error())

    def seal_inputs(path: Path, profile: AppContainer) -> None:
        # Protect the staging ACL from host TEMP inheritance. The profile gets read/execute
        # and the explicit owner-rights ACE controls the owner's implicit ACL rights.
        sddl = f"D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;GRGX;;;{profile.sid_text})"
        descriptor = wintypes.LPVOID()
        if not _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(descriptor), None
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not _advapi.SetFileSecurityW(str(path), _PROTECTED_DACL, descriptor):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            _kernel.LocalFree(descriptor)

    def copy_checkout(source: Path, destination: Path, check: Callable[[], None]) -> None:
        """Copy a local tree without following links or reopening verified file paths."""
        entries = 0
        total = 0

        def walk(handle: int, current: Path, output: Path, depth: int) -> None:
            nonlocal entries, total
            if depth > 128:
                raise OSError("Windows checkout exceeds 128 directory levels")
            output.mkdir()
            for name, attributes in _entries(handle):
                check()
                if depth == 0 and name in DEFAULT_IGNORE:
                    continue
                entries += 1
                if entries > MAX_FILES:
                    raise OSError(f"Windows checkout exceeds {MAX_FILES} entries")
                path = current / name
                dest = output / name
                if not name or any(c in name for c in "\\/:\0"):
                    raise OSError("invalid Windows path component")
                if path.is_reserved() or name.endswith((" ", ".")):
                    raise OSError(f"cannot stage ambiguous Windows path: {path}")
                if attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    relative = path.relative_to(source).as_posix()
                    raise OSError(
                        "cannot stage Windows reparse point. Symlinks and junctions are "
                        f"unsupported inside the staged target. Entry: {relative}"
                    )
                if attributes & stat.FILE_ATTRIBUTE_DIRECTORY:
                    with _directory(handle, path) as subdir:
                        walk(subdir, path, dest, depth + 1)
                    continue
                with _file(handle, path) as inp:
                    if os.fstat(inp.fileno()).st_nlink > 1:
                        raise OSError(_hardlink_staging_message(path.relative_to(source)))
                    with dest.open("xb") as out:
                        while data := inp.read(1024 * 1024):
                            check()
                            total += len(data)
                            if total > MAX_HASHED_TOTAL:
                                raise OSError("Windows checkout exceeds the staging byte limit")
                            out.write(data)

        with _local_directory(source) as handle:
            walk(handle, source, destination, 0)


else:

    @contextmanager
    def _open_ancestor_pyproject(path: Path) -> Iterator[IO[bytes]]:
        with path.open("rb") as stream:
            yield stream

    def seal_inputs(path: Path, profile: AppContainer) -> None:
        raise OSError("Windows staging requires Windows")

    def copy_checkout(source: Path, destination: Path, check: Callable[[], None]) -> None:
        raise OSError("Windows staging requires Windows")


_MYPY_DISTRIBUTIONS = (
    "mypy",
    "mypy-extensions",
    "pathspec",
    "typing-extensions",
    "librt",
    "ast-serialize",
)


def _stage_mypy(
    checkout: Path, target: Path, copy: Callable[[str | Path, str | Path], None]
) -> None:
    """Copy only the host interpreter's installed mypy runtime and its allowlisted dependencies."""
    installed_roots = {Path(sysconfig.get_path(key)).resolve() for key in ("purelib", "platlib")}
    for name in _MYPY_DISTRIBUTIONS:
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError as exc:
            if name in {"librt", "ast-serialize"}:
                continue  # Older mypy releases do not use these compiled dependencies.
            raise OSError(
                f"install {name} in the SaraSec Python environment for Windows mypy"
            ) from exc
        root = Path(str(dist.locate_file(""))).resolve(strict=True)
        if root not in installed_roots or root.is_relative_to(checkout) or dist.files is None:
            raise OSError(f"cannot verify installed distribution location: {name}")
        for entry in dist.files:
            relative = Path(str(entry))
            if relative.is_absolute() or relative.drive or not relative.parts:
                raise OSError(f"invalid installed distribution path: {name}")
            if ".." in relative.parts or "__pycache__" in relative.parts:
                continue
            if relative.suffix.lower() in (".pth", ".pyc"):
                continue
            if relative.parts[0].lower() in {"sitecustomize.py", "usercustomize.py"}:
                raise OSError(f"unexpected Python startup hook in {name}")
            source = (root / relative).resolve(strict=True)
            if not source.is_relative_to(root) or not source.is_file():
                raise OSError(f"cannot verify installed runtime file: {name}/{relative}")
            destination = target / relative
            if destination.exists():
                raise OSError(f"overlapping installed runtime file: {name}/{relative}")
            destination.parent.mkdir(parents=True, exist_ok=True)
            copy(source, destination)


def stage_bundle_check(
    checkout: Path,
    bundle: WindowsBundleCheck,
    tool: tuple[str, Path] | None,
    destination: Path,
    profile: AppContainer,
    check: Callable[[], None],
) -> tuple[Path, list[str]]:
    destination.mkdir()
    seal_inputs(destination, profile)
    target = destination / "checkout"
    copy_checkout(checkout, target, check)

    def copy_file(source: str | Path, target: str | Path) -> None:
        check()
        shutil.copyfile(source, target)

    runtime = destination / "runtime"
    runtime.mkdir()
    base = Path(sys.base_prefix)
    for path in sorted(base.glob("*.dll")):
        copy_file(path, runtime / path.name)
    copy_file(base / "python.exe", runtime / "python.exe")
    for directory in ("DLLs", "Lib"):
        if (base / directory).is_dir():
            shutil.copytree(
                base / directory,
                runtime / directory,
                ignore=shutil.ignore_patterns("site-packages", "__pycache__"),
                copy_function=copy_file,
            )
    if tool is not None:
        name, binary = tool
        copy_file(binary, runtime / f"{name}.exe")
    if bundle.check_id == "mypy":
        _stage_mypy(checkout, runtime / "Lib" / "site-packages", copy_file)

    # The adapter already copied and verified the digest of this private package.
    staged_package = destination / "package"
    shutil.copytree(bundle.package, staged_package, copy_function=copy_file)
    return target, [
        str(runtime / "python.exe"),
        "-E",
        "-s",
        "-S",
        "-B",
        str(staged_package / bundle.script),
    ]
