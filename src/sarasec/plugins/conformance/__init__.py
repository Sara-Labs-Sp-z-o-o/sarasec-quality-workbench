"""Versioned host conformance fixtures for v1 plugin descriptors.

``cases()`` lists synthetic descriptors with the outcome every conforming host must
report. ``sample_plugin()`` is a complete synthetic package (no executable code) and
``runnable_plugin()`` an independently packaged one that runs through the host.
Plugin authors can run ``sarasec plugins validate`` on their own package; host
implementations run :func:`check_case` over every case.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from sarasec.plugins.compat import HOST_API, HostApi, incompatibility
from sarasec.plugins.descriptor import DescriptorError, parse_descriptor

FIXTURE_DIR = Path(__file__).parent
CONFORMANCE_VERSION = "1.2"


@dataclass(frozen=True)
class Case:
    file: str
    outcome: str
    error: str | None = None

    @property
    def path(self) -> Path:
        return FIXTURE_DIR / "descriptors" / self.file


def cases() -> tuple[Case, ...]:
    raw = yaml.safe_load((FIXTURE_DIR / "cases.yaml").read_text(encoding="utf-8"))
    return tuple(Case(**item) for item in raw)


def sample_plugin() -> Path:
    return FIXTURE_DIR / "sample-plugin"


def runnable_plugin() -> Path:
    """A synthetic independent package whose check executes (version 1.2).

    The end-to-end suite runs it next to the default bundle through the same host paths.
    """
    return FIXTURE_DIR / "runnable-plugin"


def check_case(case: Case, host: HostApi = HOST_API) -> tuple[str, str]:
    """Return (observed outcome, host message) for one case."""
    try:
        descriptor = parse_descriptor(yaml.safe_load(case.path.read_text(encoding="utf-8")))
    except DescriptorError as exc:
        return "invalid", "; ".join(exc.problems) or str(exc)
    reason = incompatibility(descriptor.host_api, host)
    return ("incompatible", reason) if reason else ("valid", "")
