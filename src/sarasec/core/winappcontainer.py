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

            text = wintypes.LPWSTR()
            if not _advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                if not text.value:
                    raise OSError("AppContainer has no SID string")
                sid_text = text.value
            finally:
                _kernel.LocalFree(text)
            yield AppContainer(sid.value, sid_text, _profile_path(sid_text))

else:

    @contextmanager
    def disposable_profile() -> Iterator[AppContainer]:
        raise OSError("AppContainer requires Windows")
        yield  # pragma: no cover
