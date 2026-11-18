"""Windows job objects: kill a command's whole process tree, including after normal exit.

``taskkill /T`` walks the parent/child links of a *running* parent, so descendants that
outlive an exited parent escape it. A job object created with KILL_ON_JOB_CLOSE tracks
every descendant regardless of the parent's state and terminates them all on demand.
"""

from __future__ import annotations

import sys

CREATE_SUSPENDED = 0x00000004

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    _TH32CS_SNAPTHREAD = 0x00000004
    _THREAD_SUSPEND_RESUME = 0x0002
    _THREAD_QUERY_LIMITED_INFORMATION = 0x0800
    _ERROR_NO_MORE_FILES = 18
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class _ThreadEntry(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ThreadID", wintypes.DWORD),
            ("th32OwnerProcessID", wintypes.DWORD),
            ("tpBasePri", wintypes.LONG),
            ("tpDeltaPri", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_uint64)
            for name in (
                "ReadOperationCount",
                "WriteOperationCount",
                "OtherOperationCount",
                "ReadTransferCount",
                "WriteTransferCount",
                "OtherTransferCount",
            )
        ]

    class _BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimits),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateJobObjectW.restype = wintypes.HANDLE
    _k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _k32.SetInformationJobObject.restype = wintypes.BOOL
    _k32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _k32.AssignProcessToJobObject.restype = wintypes.BOOL
    _k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _k32.Thread32First.restype = _k32.Thread32Next.restype = wintypes.BOOL
    _k32.Thread32First.argtypes = _k32.Thread32Next.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_ThreadEntry),
    ]
    _k32.OpenThread.restype = wintypes.HANDLE
    _k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.GetProcessIdOfThread.restype = wintypes.DWORD
    _k32.GetProcessIdOfThread.argtypes = [wintypes.HANDLE]
    _k32.ResumeThread.restype = wintypes.DWORD
    _k32.ResumeThread.argtypes = [wintypes.HANDLE]

    def _primary_thread_id(pid: int) -> int:
        snapshot = _k32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
        if snapshot == _INVALID_HANDLE_VALUE or snapshot is None:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            entry = _ThreadEntry()
            size = ctypes.sizeof(entry)
            entry.dwSize = size
            thread_id = None
            found = _k32.Thread32First(snapshot, ctypes.byref(entry))
            while found:
                if entry.dwSize < _ThreadEntry.th32OwnerProcessID.offset + ctypes.sizeof(
                    wintypes.DWORD
                ):
                    raise OSError("incomplete Windows thread snapshot record")
                if entry.th32OwnerProcessID == pid:
                    if thread_id is not None:
                        raise OSError("suspended process has multiple threads")
                    thread_id = int(entry.th32ThreadID)
                entry.dwSize = size
                found = _k32.Thread32Next(snapshot, ctypes.byref(entry))
            error = ctypes.get_last_error()
            if error != _ERROR_NO_MORE_FILES:
                raise ctypes.WinError(error)
            if thread_id is None:
                raise OSError("suspended process has no primary thread")
            return thread_id
        finally:
            _k32.CloseHandle(snapshot)

    def resume_suspended_process(pid: int) -> None:
        """Resume the primary thread of a process created with CREATE_SUSPENDED.

        CPython Popen closes the CreateProcess thread handle, so look it up via
        a documented thread snapshot. The Popen process handle keeps the PID
        valid, and the new process has exactly one thread before it can run.
        """
        thread = _k32.OpenThread(
            _THREAD_SUSPEND_RESUME | _THREAD_QUERY_LIMITED_INFORMATION,
            False,
            _primary_thread_id(pid),
        )
        if not thread:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if _k32.GetProcessIdOfThread(thread) != pid:
                raise OSError("suspended Windows thread no longer belongs to the command")
            count = _k32.ResumeThread(thread)
            if count == 0xFFFFFFFF:
                raise ctypes.WinError(ctypes.get_last_error())
            if count != 1:
                raise OSError("unexpected suspend count for the command's primary thread")
        finally:
            _k32.CloseHandle(thread)

    class JobObject:
        """A kill-on-close job. Create, assign the suspended process, then close."""

        def __init__(self) -> None:
            handle = _k32.CreateJobObjectW(None, None)
            if not handle:
                raise OSError(ctypes.get_last_error(), "CreateJobObject failed")
            self._handle: int | None = int(handle)
            limits = _ExtendedLimits()
            limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = _k32.SetInformationJobObject(
                handle,
                _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(limits),
                ctypes.sizeof(limits),
            )
            if not ok:
                err = ctypes.get_last_error()
                self.close()
                raise OSError(err, "SetInformationJobObject failed")

        def assign(self, process_handle: int) -> None:
            if self._handle is None or not _k32.AssignProcessToJobObject(
                self._handle, process_handle
            ):
                raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject failed")

        def close(self) -> None:
            if self._handle is not None:
                _k32.CloseHandle(self._handle)
                self._handle = None

else:

    def resume_suspended_process(pid: int) -> None:
        raise NotImplementedError

    class JobObject:
        """Placeholder so importers type-check; only used on Windows."""

        def assign(self, process_handle: int) -> None:
            raise NotImplementedError

        def close(self) -> None:
            raise NotImplementedError
