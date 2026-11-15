"""Declarative HTTP scope previews; metadata never grants network permission."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from sarasec.config.schema import Manifest
from sarasec.plugins.descriptor import has_control_chars

if TYPE_CHECKING:
    from sarasec.plugins.registry import RegisteredCheck

EXTENSION = "org.sarasec.http-preview"


def preview_lines(preview: dict[str, Any]) -> tuple[str, ...]:
    hosts = ", ".join(preview["allowed_hosts"]) or "(none)"
    return (
        f"Scope: {preview['environment']}; allowed hosts: {hosts}",
        f"Budget: {preview['max_requests']} requests, {preview['max_duration_seconds']}s, "
        f"{preview['max_concurrency']} concurrent",
        *preview["requests"],
    )


def network_preview(
    registered: RegisteredCheck, settings: dict[str, Any], manifest: Manifest
) -> dict[str, Any] | None:
    descriptor = registered.plugin.descriptor
    if descriptor is None or EXTENSION not in descriptor.extensions:
        return None
    previews = descriptor.extensions[EXTENSION]
    if not isinstance(previews, dict):
        raise ValueError(f"{EXTENSION} must map check ids to previews")
    spec = previews.get(registered.check.id)
    if spec is None:
        return None
    if not isinstance(spec, dict) or set(spec) != {
        "base_url_option",
        "environment_option",
        "requests",
    }:
        raise ValueError("HTTP preview needs base_url_option, environment_option and requests")
    url_key, env_key = spec["base_url_option"], spec["environment_option"]
    if not isinstance(url_key, str) or not isinstance(env_key, str):
        raise ValueError("HTTP preview option names must be strings")
    base, environment = settings.get(url_key), settings.get(env_key)
    if (
        not isinstance(base, str)
        or len(base) > 512
        or has_control_chars(base)
        or any(c.isspace() for c in base)
    ):
        raise ValueError("HTTP preview needs a bounded base URL without whitespace")
    try:
        parts = urlsplit(base)
        port = parts.port
    except ValueError as exc:
        raise ValueError("HTTP preview needs a valid host and port") from exc
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or port == 0
    ):
        raise ValueError(
            "HTTP preview needs an http(s) base URL without credentials, query or fragment"
        )
    if environment not in ("isolated_test", "staging"):
        raise ValueError("HTTP preview requires isolated_test or staging")
    raw = spec["requests"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= 32:
        raise ValueError("HTTP preview needs between 1 and 32 requests")
    requests = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"method", "path"}:
            raise ValueError("HTTP preview requests need method and path")
        method, path = item["method"], item["path"]
        if method not in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"):
            raise ValueError("HTTP preview has an unsupported method")
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or path.startswith("//")
            or len(path) > 512
            or any(c in path for c in "\\?#")
            or has_control_chars(path)
            or any(c.isspace() for c in path)
        ):
            raise ValueError("HTTP preview paths must be bounded origin paths")
        requests.append(f"{method} {base.rstrip('/')}{path}")
    limits = manifest.network_tests
    return {
        "environment": environment,
        "requests": requests,
        "allowed_hosts": list(limits.allowed_hosts),
        "max_requests": limits.max_requests,
        "max_duration_seconds": limits.max_duration_seconds,
        "max_concurrency": limits.max_concurrency,
    }
