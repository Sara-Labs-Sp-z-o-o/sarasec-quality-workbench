"""When the host lets a plugin check use the network, and what it tells the check.

A descriptor's ``permissions.network`` is a request. The host grants it only when the target's
manifest names where dynamic tests may go: ``execution.network`` is ``allowed``, the run is not a
pull request, ``network_tests`` lists hosts, and at least one environment is both declared by the
target and allowed for network tests. There is no production environment, so a production
scan can never be granted.

The sandbox cannot filter by destination, so the grant is also handed to the check
(``SARASEC_NETWORK_GRANT``) and the check must refuse any host, address or budget outside it
before it sends a request.
"""

from __future__ import annotations

from dataclasses import dataclass

from sarasec.config.loader import canonical_json
from sarasec.config.schema import Manifest

GRANT_VARIABLE = "SARASEC_NETWORK_GRANT"


@dataclass(frozen=True)
class NetworkGrant:
    environments: tuple[str, ...]
    hosts: tuple[str, ...]
    max_requests: int
    max_duration_seconds: int
    max_concurrency: int

    def to_json(self) -> str:
        return canonical_json(
            {
                "environments": list(self.environments),
                "hosts": list(self.hosts),
                "max_requests": self.max_requests,
                "max_duration_seconds": self.max_duration_seconds,
                "max_concurrency": self.max_concurrency,
            }
        )


def network_grant(manifest: Manifest, *, pull_request: bool) -> NetworkGrant | str:
    """The grant for this manifest, or the reason there is none."""
    if pull_request:
        return "network checks do not run in pull_request context"
    if manifest.execution.network != "allowed":
        return "execution.network is denied"
    tests = manifest.network_tests
    if not tests.allowed_hosts:
        return "network_tests.allowed_hosts is empty; name the hosts dynamic tests may contact"
    declared = {env.value for env in manifest.target.environments}
    environments = tuple(env.value for env in tests.allowed_environments if env.value in declared)
    if not environments:
        return (
            "no environment is both declared in target.environments and allowed in "
            "network_tests.allowed_environments"
        )
    return NetworkGrant(
        environments=environments,
        hosts=tuple(tests.allowed_hosts),
        max_requests=tests.max_requests,
        max_duration_seconds=tests.max_duration_seconds,
        max_concurrency=tests.max_concurrency,
    )
