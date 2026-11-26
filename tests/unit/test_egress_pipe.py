from __future__ import annotations

import io
import ssl

import pytest
from api_support import serve
from test_egress import grant, status, talk
from test_egress_tls import tls_api

from sarasec.core.egress import MAX_PIPE_REQUEST_BYTES, EgressBroker
from sarasec.core.egress_pipe import relay_pipe_request
from sarasec.core.winjob import BrokerPipes


def frame(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def request(authority: str, *, scheme: str = "http", suffix: bytes = b"") -> bytes:
    return f"GET {scheme}://{authority}/health HTTP/1.1\r\nHost: {authority}\r\n".encode() + (
        suffix or b"\r\n"
    )


def test_pipe_uses_the_brokers_destination_and_request_limits() -> None:
    with serve() as allowed, serve() as denied:
        broker = EgressBroker(grant(allowed.authority, max_requests=1))
        source = io.BytesIO(
            b"".join(frame(request(api.authority)) for api in (allowed, denied, allowed))
        )
        output = io.BytesIO()
        pipes = BrokerPipes(source, output)
        tls = ssl.create_default_context()
        for expected in (200, 403, 403):
            start = output.tell()
            assert relay_pipe_request(pipes, broker, tls)
            chunk = output.getvalue()[start:]
            assert int.from_bytes(chunk[:4], "big") == len(chunk) - 4
            assert status(chunk[4:]) == expected
        assert not relay_pipe_request(pipes, broker, tls)
        assert allowed.seen == [("GET", "/health", None)] and not denied.seen
        assert broker.report().requests == 1
        assert broker.report().outside == 1 and broker.report().stopped


@pytest.mark.parametrize("trusted", [True, False])
def test_pipe_performs_upstream_tls_on_the_host(trusted: bool) -> None:
    with tls_api(trusted=trusted) as (api, broker):
        assert broker.tls is not None
        wire = request(api.authority, scheme="https")
        assert status(talk(broker, wire)) == 400  # the socket proxy still requires CONNECT
        reply = broker.exchange_pipe(wire, broker.tls.upstream)
        assert status(reply) == (200 if trusted else 502)
        assert api.seen == ([("GET", "/health", None)] if trusted else [])
        assert broker.report().requests == 1
        assert broker.report().unreachable == (0 if trusted else 1)


def test_pipe_will_not_use_an_unverified_tls_context() -> None:
    with serve() as api:
        broker = EgressBroker(grant(api.authority))
        context = ssl.create_default_context()
        context.check_hostname = False
        with pytest.raises(ValueError, match="verified upstream TLS"):
            broker.exchange_pipe(request(api.authority, scheme="https"), context)
        assert broker.report().requests == 0 and not api.seen


@pytest.mark.parametrize(
    "payload",
    [b"", b"abc", b"\0\0\0\0", (MAX_PIPE_REQUEST_BYTES + 1).to_bytes(4, "big"), b"\0\0\0\x02x"],
)
def test_bad_frames_stop_without_sending_a_request(payload: bytes) -> None:
    with serve() as api:
        broker = EgressBroker(grant(api.authority))
        output = io.BytesIO()
        pipes = BrokerPipes(io.BytesIO(payload), output)
        assert not relay_pipe_request(pipes, broker, ssl.create_default_context())
        assert broker.report().outside == int(bool(payload))
        assert not output.getvalue() and not api.seen


def test_pipe_rejects_multiple_requests_connect_and_upgrades() -> None:
    with serve() as api:
        broker = EgressBroker(grant(api.authority))
        context = ssl.create_default_context()
        wire = request(api.authority)
        for message in (
            wire + wire,
            request(api.authority, suffix=b"Upgrade: websocket\r\n\r\n"),
            f"CONNECT {api.authority} HTTP/1.1\r\n\r\n".encode(),
        ):
            assert status(broker.exchange_pipe(message, context)) == 403
        assert not api.seen and broker.report().requests == 0
        assert broker.report().outside == 3
