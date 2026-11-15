from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "examples" / "targets" / "demo" / "sarasec.yaml"

# The bundle's check scripts import their sibling helper as a top-level module, exactly as the
# host runs them, so unit tests can import the checks the same way.
for package in ("quality", "security"):
    sys.path.insert(0, str(ROOT / "src" / "sarasec" / "bundle" / package))


@pytest.fixture
def demo_manifest() -> Path:
    return DEMO


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    monkeypatch.setenv("SARASEC_HOME", str(home))
    return home


@pytest.fixture(autouse=True)
def not_a_pull_request_job(monkeypatch: pytest.MonkeyPatch) -> None:
    """The suite itself may run in a pull request job, which would deny every network grant."""
    for name in ("GITHUB_EVENT_NAME", "CI_MERGE_REQUEST_IID", "CHANGE_ID", "BITBUCKET_PR_ID"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def egress_is_confinable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Planning must not depend on the host OS; tests of the real answer restore it."""
    from sarasec.core import planner

    monkeypatch.setattr(planner, "egress_support", lambda: None)
