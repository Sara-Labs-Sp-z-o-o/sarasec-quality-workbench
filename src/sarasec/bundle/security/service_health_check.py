"""Observe the HTTP status of one explicitly granted service health endpoint."""

from __future__ import annotations

import sys
from typing import Any

import _bundle
import _net
from _bundle import Result


def run(config: dict[str, Any]) -> Result:
    base_url = config["base_url"]
    endpoint = _net.parse_endpoint(base_url)
    if endpoint.prefix or "?" in base_url or "#" in base_url:
        raise _net.Refused("service health requires a base URL at the origin root")
    guard = _net.Guard(
        _net.load_grant(), endpoint, config["environment"], ("GET",), paths=frozenset({"/health"})
    )
    try:
        reply = guard.exchange("GET", "/health", {})
    except (_net.Stopped, _net.Unreachable):
        return Result(unit="health checks", detail="Health endpoint did not complete")
    return Result(
        analyzed=int(200 <= reply.status < 300 and not reply.truncated),
        unit="health checks",
        detail=("Health response was truncated" if reply.truncated else f"HTTP {reply.status}"),
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
