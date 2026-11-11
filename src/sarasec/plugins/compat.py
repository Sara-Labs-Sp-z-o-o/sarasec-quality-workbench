"""Host API versioning and compatibility checks.

Incompatible contract changes bump the major version; additive changes bump the minor.
Compatibility is decided from the declared host API range, never from package versions.
"""

from __future__ import annotations

from dataclasses import dataclass

from sarasec.plugins.descriptor import HostApiRange


@dataclass(frozen=True, order=True)
class HostApi:
    major: int
    minor: int

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}"


HOST_API = HostApi(1, 0)


def incompatibility(declared: HostApiRange, host: HostApi = HOST_API) -> str | None:
    """Return why ``declared`` cannot run on ``host``, or None when it is compatible."""
    if declared.major > host.major:
        return f"requires host API {declared.major}.x; this host provides {host}"
    if declared.major < host.major:
        return f"built for host API {declared.major}.x; this host provides {host}"
    if declared.min_minor > host.minor:
        return f"requires host API >= {declared.major}.{declared.min_minor}; host is {host}"
    if declared.max_minor is not None and host.minor > declared.max_minor:
        return f"supports host API <= {declared.major}.{declared.max_minor}; host is {host}"
    return None
