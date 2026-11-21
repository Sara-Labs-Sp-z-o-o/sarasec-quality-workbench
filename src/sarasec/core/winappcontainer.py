"""Disposable Windows AppContainer identity and its private workspace."""

from __future__ import annotations

import sys
import uuid
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AppContainer:
    sid: int
    sid_text: str
    workspace: Path


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _userenv = ctypes.WinDLL("userenv", use_last_error=True)
    _advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _ole = ctypes.WinDLL("ole32")

    _SidArray = ctypes.POINTER(wintypes.LPVOID)

    _userenv.CreateAppContainerProfile.restype = ctypes.c_long
    _userenv.CreateAppContainerProfile.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.LPVOID),
    ]
    _userenv.DeleteAppContainerProfile.restype = ctypes.c_long
    _userenv.DeleteAppContainerProfile.argtypes = [wintypes.LPCWSTR]
    _userenv.GetAppContainerFolderPath.restype = ctypes.c_long
    _userenv.GetAppContainerFolderPath.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    _advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    _advapi.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
    _advapi.FreeSid.restype = wintypes.LPVOID
    _advapi.FreeSid.argtypes = [wintypes.LPVOID]
    _kernel.LocalFree.restype = wintypes.LPVOID
    _kernel.LocalFree.argtypes = [wintypes.LPVOID]
    _ole.CoTaskMemFree.restype = None
    _ole.CoTaskMemFree.argtypes = [wintypes.LPVOID]

    def _check_hresult(code: int, operation: str) -> None:
        if code < 0:
            raise OSError(f"{operation} failed (HRESULT 0x{code & 0xFFFFFFFF:08x})")

    def _profile_path(sid: str) -> Path:
        name = wintypes.LPWSTR()
        try:
            _check_hresult(
                _userenv.GetAppContainerFolderPath(sid, ctypes.byref(name)),
                "GetAppContainerFolderPath",
            )
            if not name.value:
                raise OSError("AppContainer has no workspace")
            return Path(name.value)
        finally:
            _ole.CoTaskMemFree(name)

    def _sid_text(sid: wintypes.LPVOID) -> str:
        text = wintypes.LPWSTR()
        if not _advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not text.value:
                raise OSError("Windows returned an empty SID string")
            return text.value
        finally:
            _kernel.LocalFree(text)

    @contextmanager
    def disposable_profile() -> Iterator[AppContainer]:
        name = f"SaraSec-{uuid.uuid4().hex}"
        sid = wintypes.LPVOID()
        with ExitStack() as stack:
            _check_hresult(
                _userenv.CreateAppContainerProfile(name, name, name, None, 0, ctypes.byref(sid)),
                "CreateAppContainerProfile",
            )
            stack.callback(
                lambda: _check_hresult(
                    _userenv.DeleteAppContainerProfile(name), "DeleteAppContainerProfile"
                )
            )
            stack.callback(_advapi.FreeSid, sid)
            if sid.value is None:
                raise OSError("AppContainer has no SID")

            sid_text = _sid_text(sid)
            yield AppContainer(sid.value, sid_text, _profile_path(sid_text))

    @contextmanager
    def _registry_read_capability() -> Iterator[tuple[int, str]]:
        """Keep the Windows registryRead SID valid through process creation."""
        derive = ctypes.WinDLL("kernelbase", use_last_error=True).DeriveCapabilitySidsFromName
        derive.restype = wintypes.BOOL
        derive.argtypes = [
            wintypes.LPCWSTR,
            ctypes.POINTER(_SidArray),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(_SidArray),
            ctypes.POINTER(wintypes.DWORD),
        ]
        groups, capabilities = _SidArray(), _SidArray()
        group_count, count = wintypes.DWORD(), wintypes.DWORD()
        if not derive(
            "registryRead",
            ctypes.byref(groups),
            ctypes.byref(group_count),
            ctypes.byref(capabilities),
            ctypes.byref(count),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if count.value != 1 or not capabilities[0]:
                raise OSError("Unexpected Windows registryRead capability SID")
            sid = int(capabilities[0])
            yield sid, _sid_text(wintypes.LPVOID(sid))
        finally:
            for sids, length in ((groups, group_count.value), (capabilities, count.value)):
                for index in range(length):
                    _kernel.LocalFree(sids[index])
                _kernel.LocalFree(sids)


else:

    @contextmanager
    def disposable_profile() -> Iterator[AppContainer]:
        raise OSError("AppContainer requires Windows")
        yield  # pragma: no cover

    @contextmanager
    def _registry_read_capability() -> Iterator[tuple[int, str]]:
        raise OSError("Windows capability SID requires Windows")
        yield  # pragma: no cover
