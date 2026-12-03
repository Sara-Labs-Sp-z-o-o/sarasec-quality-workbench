"""Run a real terminal and verify the app opens and exits with Ctrl+Q."""

import os
import select
import socket
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from time import monotonic, sleep


def _wait_for_terminal_frame(
    fd: int | socket.socket, read: Callable[[], bytes], expected: tuple[bytes, ...]
) -> None:
    deadline = monotonic() + 15
    output = bytearray()
    while monotonic() < deadline:
        readable, _, _ = select.select([fd], [], [], 0.1)
        if not readable:
            continue
        try:
            data = read()
        except OSError:
            break
        if not data:
            break
        output.extend(data)
        if all(fragment in output for fragment in expected):
            return
        if len(output) > 160_000:
            break
    raise AssertionError(f"the TUI did not render its first screen: {bytes(output[-900:])!r}")


def _wait_for_terminal_exit(
    fd: int | socket.socket, read: Callable[[], bytes], running: Callable[[], bool]
) -> None:
    deadline = monotonic() + 10
    while running() and monotonic() < deadline:
        readable, _, _ = select.select([fd], [], [], 0.1)
        if readable:
            try:
                if read():
                    continue
            except OSError:
                pass
            sleep(0.05)
    assert not running(), "Ctrl+Q did not close the installed TUI"


def verify_terminal(
    entrypoint: Path,
    args: tuple[str, ...],
    *,
    env: dict[str, str],
    cwd: Path | None = None,
    expected: tuple[bytes, ...] = (),
    windows_cmdline: str | None = None,
) -> None:
    env = {
        key: value
        for key, value in env.items()
        if not (key == "TEXTUAL" or key.startswith("TEXTUAL_"))
    }
    env["TERM"] = "xterm-256color"
    expected += (b"SaraSec Quality Workbench", b"Quit")
    if sys.platform == "win32":
        import importlib

        winpty = importlib.import_module("winpty")
        console = winpty.PTY(100, 24, backend=winpty.Backend.ConPTY)
        env_block = "\0".join(f"{key}={value}" for key, value in env.items()) + "\0"
        # ConPTY joins the executable and arguments into a Windows command line.
        executable = subprocess.list2cmdline([str(entrypoint)])
        cmdline = windows_cmdline if windows_cmdline is not None else subprocess.list2cmdline(args)
        assert console.spawn(
            executable, cmdline=cmdline, cwd=str(cwd) if cwd else None, env=env_block
        )
        terminal = winpty.PtyProcess(console)
        try:
            # The pinned PtyProcess forwards console bytes through this local socket.
            output = terminal.fileobj
            _wait_for_terminal_frame(output, lambda: bytes(output.recv(8192)), expected)
            terminal.write("\x11")  # Ctrl+Q
            _wait_for_terminal_exit(output, lambda: bytes(output.recv(8192)), console.isalive)
            assert terminal.exitstatus == 0
        finally:
            terminal.close(force=True)
        return

    import fcntl
    import pty
    import struct
    import termios

    master, slave = pty.openpty()
    try:
        with os.fdopen(slave, "r+b", buffering=0) as child_terminal:
            fcntl.ioctl(child_terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
            child = subprocess.Popen(
                [str(entrypoint), *args],
                stdin=child_terminal,
                stdout=child_terminal,
                stderr=child_terminal,
                env=env,
                cwd=cwd,
            )
        with child as process:
            try:
                _wait_for_terminal_frame(master, lambda: os.read(master, 8192), expected)
                os.write(master, b"\x11")  # Ctrl+Q
                _wait_for_terminal_exit(
                    master, lambda: os.read(master, 8192), lambda: process.poll() is None
                )
                assert process.returncode == 0
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        os.close(master)
