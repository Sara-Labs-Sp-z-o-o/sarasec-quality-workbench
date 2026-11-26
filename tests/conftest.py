from __future__ import annotations

import sys
from pathlib import Path

import pytest
from security_ci_support import RequiredSecurityScanners

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "examples" / "targets" / "demo" / "sarasec.yaml"


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--require-security-scanners",
        action="store_true",
        help="require real security scanners and an OS sandbox, and fail on any skip",
    )


def pytest_configure(config: pytest.Config) -> None:
    if config.getoption("--require-security-scanners"):
        config.pluginmanager.register(RequiredSecurityScanners(), "required-security-scanners")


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
    """Tests set their own CI context, independent of the CI job running this suite."""
    from sarasec.core.netgrant import _CI_MARKERS

    for name in _CI_MARKERS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def egress_is_confinable(monkeypatch: pytest.MonkeyPatch) -> None:
    """Planning must not depend on the host OS; tests of the real answer restore it."""
    from sarasec.core import planner

    monkeypatch.setattr(planner, "egress_support", lambda: None)

# Temporary shared-fixture change to exercise the full CI fallback.
