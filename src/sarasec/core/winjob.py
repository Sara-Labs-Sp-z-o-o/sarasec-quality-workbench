"""Launch Windows commands directly inside a kill-on-close job."""

from __future__ import annotations

import sys
from collections.abc import Mapping, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Protocol

BROKER_READ_HANDLE = "SARASEC_BROKER_READ_HANDLE"
BROKER_WRITE_HANDLE = "SARASEC_BROKER_WRITE_HANDLE"


@dataclass(frozen=True)
class BrokerPipes:
    """Host endpoints for the child broker's requests and responses."""

    requests: IO[bytes]
    responses: IO[bytes]


class WindowsBroker(Protocol):
    def start(self, pipes: BrokerPipes) -> None: ...
    def revoke(self) -> None: ...


class WindowsProcess(Protocol):
    pid: int
    returncode: int | None
    stdout: IO[bytes]
    stderr: IO[bytes]
    broker: BrokerPipes | None

    def poll(self) -> int | None: ...
    def wait(self, timeout: float | None = None) -> int: ...


if sys.platform == "win32":
    import ctypes
    import math
    import msvcrt
    import os
    import subprocess
    from ctypes import wintypes
    from functools import cmp_to_key
    from itertools import groupby

    from sarasec.core.winappcontainer import _registry_read_capability

    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    _PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
    _PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D
    _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
    _PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY = 0x0002000F
    _ALL_APPLICATION_PACKAGES_OPT_OUT = 1
    _EXTENDED_STARTUPINFO_PRESENT = 0x00080000
    _CREATE_UNICODE_ENVIRONMENT = 0x00000400
    _STARTF_USESTDHANDLES = 0x00000100
    _WAIT_OBJECT_0 = 0
    _WAIT_TIMEOUT = 258
    _INFINITE = 0xFFFFFFFF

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

    class _StartupInfo(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", wintypes.LPVOID),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class _StartupInfoEx(ctypes.Structure):
        _fields_ = [
            ("StartupInfo", _StartupInfo),
            ("lpAttributeList", wintypes.LPVOID),
        ]

    class _SidAndAttributes(ctypes.Structure):
        _fields_ = [("Sid", wintypes.LPVOID), ("Attributes", wintypes.DWORD)]

    class _SecurityCapabilities(ctypes.Structure):
        _fields_ = [
            ("AppContainerSid", wintypes.LPVOID),
            ("Capabilities", wintypes.LPVOID),
            ("CapabilityCount", wintypes.DWORD),
            ("Reserved", wintypes.DWORD),
        ]

    class _ProcessInformation(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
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
    _k32.CloseHandle.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    _k32.InitializeProcThreadAttributeList.argtypes = [
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    _k32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    _k32.UpdateProcThreadAttribute.argtypes = [
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.c_size_t,
        wintypes.LPVOID,
        ctypes.c_size_t,
        wintypes.LPVOID,
        wintypes.LPVOID,
    ]
    _k32.DeleteProcThreadAttributeList.restype = None
    _k32.DeleteProcThreadAttributeList.argtypes = [wintypes.LPVOID]
    _k32.CreateProcessW.restype = wintypes.BOOL
    _k32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.BOOL,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPCWSTR,
        ctypes.POINTER(_StartupInfoEx),
        ctypes.POINTER(_ProcessInformation),
    ]
    _k32.WaitForSingleObject.restype = wintypes.DWORD
    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.GetExitCodeProcess.restype = wintypes.BOOL
    _k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]

    _k32.CompareStringOrdinal.restype = ctypes.c_int
    _k32.CompareStringOrdinal.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        wintypes.LPCWSTR,
        ctypes.c_int,
        wintypes.BOOL,
    ]

    def _check(ok: int, operation: str) -> None:
        if not ok:
            number = ctypes.get_last_error()
            raise OSError(number, f"{operation}: {ctypes.FormatError(number).strip()}")

    def _close_process(info: _ProcessInformation) -> None:
        if info.hProcess:
            _k32.CloseHandle(info.hProcess)

    def _close_thread(info: _ProcessInformation) -> None:
        if info.hThread:
            _k32.CloseHandle(info.hThread)

    class _Process:
        def __init__(
            self,
            argv: Sequence[str],
            info: _ProcessInformation,
            stdout: IO[bytes],
            stderr: IO[bytes],
            broker: BrokerPipes | None,
        ) -> None:
            self._argv = argv
            self._handle = info.hProcess
            self.pid: int = info.dwProcessId
            self.returncode: int | None = None
            self.stdout = stdout
            self.stderr = stderr
            self.broker = broker

        def poll(self) -> int | None:
            try:
                return self.wait(timeout=0)
            except subprocess.TimeoutExpired:
                return None

        def wait(self, timeout: float | None = None) -> int:
            if self.returncode is None:
                milliseconds = _INFINITE if timeout is None else math.ceil(max(0, timeout) * 1000)
                result = _k32.WaitForSingleObject(self._handle, milliseconds)
                if result == _WAIT_TIMEOUT:
                    assert timeout is not None
                    raise subprocess.TimeoutExpired(self._argv, timeout)
                _check(result == _WAIT_OBJECT_0, "WaitForSingleObject")
                code = wintypes.DWORD()
                _check(
                    _k32.GetExitCodeProcess(self._handle, ctypes.byref(code)), "GetExitCodeProcess"
                )
                self.returncode = code.value
            return self.returncode

    def _pipe(
        parent: ExitStack, child: ExitStack, *, to_child: bool = False
    ) -> tuple[IO[bytes], int]:
        read_fd, write_fd = os.pipe()
        parent_fd, child_fd = (write_fd, read_fd) if to_child else (read_fd, write_fd)
        child.callback(os.close, child_fd)
        try:
            stream = (
                os.fdopen(parent_fd, "wb", buffering=0) if to_child else os.fdopen(parent_fd, "rb")
            )
        except BaseException:
            os.close(parent_fd)
            raise
        parent.enter_context(stream)
        return stream, msvcrt.get_osfhandle(child_fd)

    def _compare_environment_names(left: str, right: str) -> int:
        result = int(_k32.CompareStringOrdinal(left, -1, right, -1, True))
        _check(result, "CompareStringOrdinal")
        return result - 2

    def _environment_block(env: Mapping[str, str]) -> str:
        for key, value in env.items():
            # Windows reserves leading '=' for drive current-directory entries.
            if not key or "=" in key[1:] or "\0" in key or "\0" in value:
                raise OSError("invalid Windows environment entry")
        ordinal = cmp_to_key(_compare_environment_names)
        entries = []
        # Sorting is stable, so the last definition of a case-insensitive name wins.
        for _, group in groupby(sorted(env, key=ordinal), key=ordinal):
            key = list(group)[-1]
            entries.append(f"{key}={env[key]}")
        return "\0".join(entries) + "\0\0"

    class JobObject:
        """An unnamed, non-inherited job with KILL_ON_JOB_CLOSE."""

        def __init__(self, broker: WindowsBroker | None = None) -> None:
            self._broker = broker
            handle = _k32.CreateJobObjectW(None, None)
            _check(bool(handle), "CreateJobObjectW")
            self._handle: int | None = int(handle)
            limits = _ExtendedLimits()
            limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            try:
                _check(
                    _k32.SetInformationJobObject(
                        handle,
                        _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                        ctypes.byref(limits),
                        ctypes.sizeof(limits),
                    ),
                    "SetInformationJobObject",
                )
            except BaseException:
                self.close()
                raise

        def start(
            self,
            argv: Sequence[str],
            cwd: Path,
            env: Mapping[str, str],
            stack: ExitStack,
            *,
            appcontainer_sid: int | None = None,
            _registry_read: bool = False,
            broker_pipes: bool = False,
        ) -> WindowsProcess:
            if self._handle is None:
                raise OSError("Windows job is closed")
            if _registry_read and appcontainer_sid is None:
                raise OSError("Windows registryRead SID requires an AppContainer")
            broker_pipes = broker_pipes or self._broker is not None
            if broker_pipes and appcontainer_sid is None:
                raise OSError("Windows broker pipes require an AppContainer")
            with ExitStack() as child:
                registry_read_sid = (
                    child.enter_context(_registry_read_capability())[0] if _registry_read else None
                )
                stdout, write_out = _pipe(stack, child)
                stderr, write_err = _pipe(stack, child)
                null_input = child.enter_context(open(os.devnull, "rb"))
                read_in = msvcrt.get_osfhandle(null_input.fileno())
                inherited = [read_in, write_out, write_err]
                child_env = {
                    key: value
                    for key, value in env.items()
                    if key.upper() not in (BROKER_READ_HANDLE, BROKER_WRITE_HANDLE)
                }
                broker = None
                if broker_pipes:
                    requests, write_request = _pipe(stack, child)
                    responses, read_response = _pipe(stack, child, to_child=True)
                    broker = BrokerPipes(requests, responses)
                    child_env[BROKER_READ_HANDLE] = str(read_response)
                    child_env[BROKER_WRITE_HANDLE] = str(write_request)
                    inherited.extend((read_response, write_request))
                handles = (wintypes.HANDLE * len(inherited))(*inherited)
                jobs = (wintypes.HANDLE * 1)(self._handle)
                # An LPAC opts out of broad All Application Packages rights.
                count = 2 if appcontainer_sid is None else 4
                size = ctypes.c_size_t()
                _k32.InitializeProcThreadAttributeList(None, count, 0, ctypes.byref(size))
                _check(bool(size.value), "size of process attribute list")
                attributes = ctypes.create_string_buffer(size.value)
                _check(
                    _k32.InitializeProcThreadAttributeList(
                        attributes, count, 0, ctypes.byref(size)
                    ),
                    "InitializeProcThreadAttributeList",
                )
                child.callback(_k32.DeleteProcThreadAttributeList, attributes)
                _check(
                    _k32.UpdateProcThreadAttribute(
                        attributes,
                        0,
                        _PROC_THREAD_ATTRIBUTE_JOB_LIST,
                        ctypes.byref(jobs),
                        ctypes.sizeof(jobs),
                        None,
                        None,
                    ),
                    "set job list",
                )

                if appcontainer_sid is not None:
                    security = _SecurityCapabilities(appcontainer_sid, None, 0, 0)
                    if registry_read_sid is not None:
                        capability = _SidAndAttributes(registry_read_sid, 4)  # SE_GROUP_ENABLED
                        security.Capabilities = ctypes.cast(
                            ctypes.byref(capability), wintypes.LPVOID
                        )
                        security.CapabilityCount = 1
                    packages_policy = wintypes.DWORD(_ALL_APPLICATION_PACKAGES_OPT_OUT)
                    for key, value in (
                        (_PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, security),
                        (_PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, packages_policy),
                    ):
                        _check(
                            _k32.UpdateProcThreadAttribute(
                                attributes,
                                0,
                                key,
                                ctypes.byref(value),
                                ctypes.sizeof(value),
                                None,
                                None,
                            ),
                            "set AppContainer policy",
                        )

                startup = _StartupInfoEx()
                startup.StartupInfo.cb = ctypes.sizeof(startup)
                startup.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
                startup.StartupInfo.hStdInput = read_in
                startup.StartupInfo.hStdOutput = write_out
                startup.StartupInfo.hStdError = write_err
                startup.lpAttributeList = ctypes.cast(attributes, wintypes.LPVOID)
                command = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
                environment = ctypes.create_unicode_buffer(_environment_block(child_env))
                info = _ProcessInformation()
                child.callback(_close_thread, info)
                stack.callback(_close_process, info)
                # Arm cleanup before Windows can create the child. Close the job
                # before the process handle and pipes, even if startup is interrupted.
                stack.callback(self.close)
                flags = (
                    _CREATE_UNICODE_ENVIRONMENT
                    | _EXTENDED_STARTUPINFO_PRESENT
                    | subprocess.CREATE_NEW_PROCESS_GROUP
                )
                if appcontainer_sid is not None:
                    flags |= subprocess.CREATE_NO_WINDOW
                if self._broker is not None:
                    assert broker is not None
                    self._broker.start(broker)
                # Expose inheritable ends only for the actual creation call.
                for handle in inherited:
                    os.set_handle_inheritable(handle, True)
                _check(
                    _k32.UpdateProcThreadAttribute(
                        attributes,
                        0,
                        _PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                        ctypes.byref(handles),
                        ctypes.sizeof(handles),
                        None,
                        None,
                    ),
                    "set inherited handle list",
                )
                _check(
                    _k32.CreateProcessW(
                        argv[0],
                        command,
                        None,
                        None,
                        True,
                        flags,
                        environment,
                        str(cwd),
                        ctypes.byref(startup),
                        ctypes.byref(info),
                    ),
                    "CreateProcessW in Windows job",
                )
                return _Process(argv, info, stdout, stderr, broker)

        def close(self) -> None:
            if self._handle is not None:
                _k32.CloseHandle(self._handle)
                self._handle = None
                if self._broker is not None:
                    self._broker.revoke()

else:

    class JobObject:
        """Importable stub on POSIX."""

        def __init__(self, broker: WindowsBroker | None = None) -> None:
            pass

        def start(
            self,
            argv: Sequence[str],
            cwd: Path,
            env: Mapping[str, str],
            stack: ExitStack,
            *,
            appcontainer_sid: int | None = None,
            _registry_read: bool = False,
            broker_pipes: bool = False,
        ) -> WindowsProcess:
            raise NotImplementedError

        def close(self) -> None:
            raise NotImplementedError
