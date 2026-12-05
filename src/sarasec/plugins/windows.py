"""The release-locked first-party checks supported by the Windows sandbox."""

from __future__ import annotations

from sarasec.bundle import load_lock
from sarasec.plugins.registry import RegisteredCheck

_WINDOWS_BUNDLE_CHECKS = {
    "quality": frozenset(
        {
            "architecture",
            "complexity",
            "coverage",
            "coverage_regression",
            "changed_coverage",
            "duplication",
            "eslint",
            "mypy",
            "performance_budget",
            "ruff",
            "test_integrity",
            "test_history",
            "tests",
            "typescript",
        }
    ),
    "security": frozenset(
        {"containers_iac", "dependencies", "llm_review", "posthog", "secrets", "service_health"}
    ),
}


def windows_bundle_supported(registered: RegisteredCheck, digest: str, *, network: bool) -> bool:
    check = registered.check.id
    if network != registered.check.permissions.network or (network and check != "service_health"):
        return False
    return any(
        package.plugin_id == registered.plugin.plugin_id
        and package.digest == digest
        and check in _WINDOWS_BUNDLE_CHECKS.get(package.directory, ())
        for package in load_lock()
    )
