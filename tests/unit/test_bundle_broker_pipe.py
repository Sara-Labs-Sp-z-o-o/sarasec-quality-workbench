"""The bundled client's framing and fail-closed transport selection."""

from __future__ import annotations

import http.client
import io

import _net
import pytest
from _broker_pipe import PipeClient

from sarasec.core.egress import MAX_DOWNLOAD_BYTES


def frame(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def test_bundled_guard_exchanges_a_request_without_opening_a_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests = io.BytesIO()
    responses = io.BytesIO(frame(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
    pipe = PipeClient(responses, requests)
    monkeypatch.setattr(_net, "inherited_client", lambda: pipe)

    def must_not_connect(*_args: object) -> None:
        pytest.fail("the pipe transport attempted a socket connection")

    monkeypatch.setattr(http.client.HTTPConnection, "connect", must_not_connect)
    grant = _net.Grant(("isolated_test",), ("api.example.test",), 1, 60, 1)
    guard = _net.Guard(
        grant, _net.parse_endpoint("https://api.example.test"), "isolated_test", ("GET",)
    )
    reply = guard.exchange("GET", "/health", {})
    assert (reply.status, reply.body, reply.truncated) == (200, b"ok", False)
    data = requests.getvalue()
    head = data[4:]
    assert int.from_bytes(data[:4], "big") == len(head)
    assert head.startswith(b"GET https://api.example.test:443/health HTTP/1.1\r\n")
    assert b"\r\nX-Sarasec-Environment: isolated_test\r\n" in head


@pytest.mark.parametrize(
    "data",
    [b"", b"\0\0\0\0", (MAX_DOWNLOAD_BYTES + 1).to_bytes(4, "big"), b"\0\0\0\x02x"],
)
def test_incomplete_or_oversized_reply_closes_both_pipes(data: bytes) -> None:
    responses, requests = io.BytesIO(data), io.BytesIO()
    pipe = PipeClient(responses, requests)
    with pytest.raises(OSError, match="pipe exchange failed"):
        pipe.exchange("GET", "http://api.example.test/health", {})
    assert responses.closed and requests.closed
    with pytest.raises(OSError, match="broker pipe is closed"):
        pipe.exchange("GET", "http://api.example.test/health", {})


def test_invalid_inherited_handles_never_fall_back_to_a_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def cannot_open() -> None:
        raise OSError("could not open the inherited Windows broker pipes")

    monkeypatch.setattr(_net, "inherited_client", cannot_open)
    grant = _net.Grant(("isolated_test",), ("api.example.test",), 1, 60, 1)
    with pytest.raises(_net.Refused, match="could not open the inherited Windows broker pipes"):
        _net.Guard(
            grant,
            _net.parse_endpoint("http://api.example.test"),
            "isolated_test",
            ("GET",),
            proxy="http://127.0.0.1:1234",
        )
