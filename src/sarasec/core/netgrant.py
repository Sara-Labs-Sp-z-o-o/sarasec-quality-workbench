"""When the host lets a plugin check use the network, and what it tells the check.

A descriptor's ``permissions.network`` is a request. The host grants it only when the target's
manifest names where dynamic tests may go: ``execution.network`` is ``allowed``, the run is not a
pull request or an ambiguous CI job, ``network_tests`` lists hosts, and at least one environment
is both declared by the
target and allowed for network tests. There is no production environment, so a production
scan can never be granted.

The sandbox gives a granted command no network of its own. The host enforces the grant in
:mod:`sarasec.core.egress`: the command reaches the listed hosts only through the host's broker
(``SARASEC_EGRESS_PROXY``), which applies the hosts, ports, addresses and budgets. The grant is
also handed to the check (``SARASEC_NETWORK_GRANT``) so it can apply stricter rules of its own,
but nothing depends on it doing so. Where the host cannot confine the network (anything but macOS
and Linux with a working sandbox) the grant is refused, never left unenforced.
"""

from __future__ import annotations

import os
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
    unreachable_hosts: tuple[str, ...] = ()  # failing to reach these is not a gap (host-side only)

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


_PULL_REQUEST_MARKERS = (
    "CI_MERGE_REQUEST_IID",
    "CHANGE_ID",
    "BITBUCKET_PR_ID",
    "CIRCLE_PULL_REQUEST",
    "CIRCLE_PULL_REQUESTS",
    "CIRCLE_PR_NUMBER",
    "GITHUB_HEAD_REF",
    "GITHUB_BASE_REF",
)
_OTHER_CI_MARKERS = (
    "CIRCLECI",
    "CIRCLE_BUILD_NUM",
    "CIRCLE_JOB",
    "CIRCLE_WORKFLOW_ID",
    "GITLAB_CI",
    "CI_PIPELINE_SOURCE",
    "CI_JOB_ID",
    "JENKINS_URL",
    "JENKINS_HOME",
    "BUILD_ID",
    "BUILD_NUMBER",
    "BITBUCKET_BUILD_NUMBER",
    "BITBUCKET_PIPELINE_UUID",
    "TF_BUILD",
    "BUILD_BUILDID",
    "TRAVIS",
    "DRONE",
    "APPVEYOR",
    "BUILDKITE",
    "TEAMCITY_VERSION",
)
_CI_MARKERS = (
    "CI",
    "CONTINUOUS_INTEGRATION",
    "GITHUB_ACTIONS",
    "GITHUB_EVENT_NAME",
    "GITHUB_REF",
    "GITHUB_RUN_ID",
    "GITHUB_JOB",
    *_OTHER_CI_MARKERS,
    *_PULL_REQUEST_MARKERS,
)
_NON_PR_GITHUB_EVENTS = frozenset({"push", "schedule", "workflow_dispatch"})


def in_pull_request_job() -> bool:
    """Whether a CI system says this job belongs to a pull request, whatever --context says.

    The context is chosen by the caller, and a job that forgets it must not turn a pull
    request's manifest (which the author controls) into network traffic.
    """
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    if event.startswith("pull_request") or event == "merge_group":
        return True
    if os.environ.get("GITHUB_REF", "").startswith("refs/pull/"):
        return True
    if os.environ.get("CI_PIPELINE_SOURCE") == "merge_request_event":
        return True
    return any(os.environ.get(name) for name in _PULL_REQUEST_MARKERS)


def ci_network_restriction() -> str | None:
    """Refuse PRs and ambiguous CI metadata before any credential or network use.

    Local invocations have no CI markers. In CI, only an identified GitHub Actions job
    with an explicitly supported non-PR event is currently understood. Absence of CircleCI
    PR variables is not proof of a non-PR job: their availability varies by integration.
    Environment metadata is a guard, not authentication of the job or its workflow.
    """
    if in_pull_request_job():
        return "pull request CI jobs"
    if not any(name in os.environ for name in _CI_MARKERS):
        return None
    if (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("GITHUB_EVENT_NAME") in _NON_PR_GITHUB_EVENTS
        and not any(name in os.environ for name in _OTHER_CI_MARKERS)
    ):
        return None
    return "CI job context is unknown; a confirmed non-PR event is required"


def network_grant(manifest: Manifest, *, pull_request: bool) -> NetworkGrant | str:
    """The grant for this manifest, or the reason there is none."""
    if pull_request or in_pull_request_job():
        return "network checks do not run in pull_request context"
    if restriction := ci_network_restriction():
        return f"network checks are disabled: {restriction}"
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
        unreachable_hosts=tuple(tests.unreachable_hosts),
    )
