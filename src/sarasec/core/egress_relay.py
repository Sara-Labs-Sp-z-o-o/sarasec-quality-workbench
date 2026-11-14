"""The sandbox side of host-enforced egress (standard library only, run as a script).

The host starts every network-granted command as ``python -I egress_relay.py CONTROL_FD PORT --
COMMAND...`` inside the sandbox. The sandbox has no network of its own, so this relay is the only
way out: it listens on a loopback port (the command finds it in ``SARASEC_EGRESS_PROXY``, with
the run's secret as the proxy login), and for every connection it makes a socket pair, passes one
end to the host over the inherited control socket and copies bytes between the connection and the
other end. The host's broker
(:mod:`sarasec.core.egress`) decides what the connection may do; nothing here is trusted, so a
command that tampers with the relay gains nothing the broker does not allow.
"""

from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import sys
import threading

PROXY_VARIABLE = "SARASEC_EGRESS_PROXY"
TOKEN_VARIABLE = "SARASEC_EGRESS_TOKEN"
_CHUNK = 65536


def _host_to_client(host: socket.socket, client: socket.socket) -> None:
    """The host's side finished: nothing more will come, so end the connection entirely."""
    try:
        while data := host.recv(_CHUNK):
            client.sendall(data)
    except OSError:
        pass
    for sock in (host, client):
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)


def _client_to_host(client: socket.socket, host: socket.socket) -> None:
    try:
        while data := client.recv(_CHUNK):
            host.sendall(data)
    except OSError:
        pass
    with contextlib.suppress(OSError):
        host.shutdown(socket.SHUT_WR)


def _pass(control: socket.socket, remote: socket.socket) -> None:
    if sys.platform == "win32":  # the host refuses network grants there; this never runs
        raise OSError("descriptor passing needs a POSIX host")
    socket.send_fds(control, [b"c"], [remote.fileno()])


def _handle(client: socket.socket, control: socket.socket, lock: threading.Lock) -> None:
    local, remote = socket.socketpair()
    try:
        with lock:
            _pass(control, remote)
    except OSError:
        client.close()
        local.close()
        return
    finally:
        remote.close()
    back = threading.Thread(target=_host_to_client, args=(local, client), daemon=True)
    back.start()
    _client_to_host(client, local)
    back.join()
    client.close()
    local.close()


def _accept_loop(listener: socket.socket, control: socket.socket) -> None:
    lock = threading.Lock()
    while True:
        try:
            client, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=_handle, args=(client, control, lock), daemon=True).start()


def main(argv: list[str]) -> int:
    try:
        control_fd, port = int(argv[1]), int(argv[2])
        if argv[3] != "--" or len(argv) < 5:
            raise ValueError
    except (IndexError, ValueError):
        print("usage: egress_relay CONTROL_FD PORT -- COMMAND...", file=sys.stderr)
        return 64
    control = socket.socket(fileno=control_fd)
    try:
        listener = socket.create_server(("127.0.0.1", port), backlog=128)
    except OSError as exc:
        print(f"egress relay cannot listen on 127.0.0.1:{port}: {exc.strerror}", file=sys.stderr)
        return 70
    env = dict(os.environ)
    token = env.pop(TOKEN_VARIABLE, "")
    login = f"sarasec:{token}@" if token else ""
    env[PROXY_VARIABLE] = f"http://{login}127.0.0.1:{listener.getsockname()[1]}"
    threading.Thread(target=_accept_loop, args=(listener, control), daemon=True).start()
    try:
        child = subprocess.Popen(argv[4:], env=env, close_fds=True)  # noqa: S603
    except OSError as exc:
        print(f"cannot start the command: {exc.strerror}", file=sys.stderr)
        return 127
    code = child.wait()
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
