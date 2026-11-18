"""Opt-in requirements for the real security-scanner CI job."""

from __future__ import annotations

import shutil

import pytest

from sarasec.core.executor import sandbox_available


def require_prerequisites() -> None:
    missing = [name for name in ("trivy", "semgrep", "trufflehog") if shutil.which(name) is None]
    if missing:
        raise pytest.UsageError(
            "required security scanners missing from PATH: " + ", ".join(missing)
        )
    if not sandbox_available():
        raise pytest.UsageError(
            "required OS sandbox is unavailable; install bubblewrap and enable unprivileged "
            "user namespaces on the Linux runner"
        )


class RequiredSecurityScanners:
    """A required integration job cannot succeed by skipping tests or modules."""

    def __init__(self) -> None:
        self.skipped: list[str] = []

    def pytest_sessionstart(self, session: pytest.Session) -> None:
        require_prerequisites()

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.skipped:
            self.skipped.append(report.nodeid)

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.skipped:
            self.skipped.append(report.nodeid)

    def pytest_sessionfinish(self, session: pytest.Session) -> None:
        if self.skipped:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            writer = session.config.get_terminal_writer()
            writer.sep("=", "Required security integration skipped", red=True)
            for node in self.skipped:
                writer.line(node, red=True)
