"""A broken integration environment must fail, including skipped tests/modules."""

from __future__ import annotations

import shutil

import pytest
import security_ci_support as support

pytest_plugins = ["pytester"]


def test_missing_scanners_fail_with_their_names(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None if name == "trivy" else name)
    with pytest.raises(pytest.UsageError, match="required security scanners missing.*trivy"):
        support.require_prerequisites()


def test_installed_scanners_do_not_replace_the_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: name)
    monkeypatch.setattr(support, "sandbox_available", lambda: False)
    with pytest.raises(pytest.UsageError, match="required OS sandbox is unavailable"):
        support.require_prerequisites()


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("def test_passes(): pass", pytest.ExitCode.OK),
        (
            "import pytest\n@pytest.mark.skip(reason='tool missing')\ndef test_skips(): pass",
            pytest.ExitCode.TESTS_FAILED,
        ),
        (
            "import pytest\npytest.skip('module unavailable', allow_module_level=True)",
            pytest.ExitCode.TESTS_FAILED,
        ),
    ],
)
def test_required_integrations_cannot_turn_skips_into_success(
    pytester: pytest.Pytester,
    monkeypatch: pytest.MonkeyPatch,
    body: str,
    expected: pytest.ExitCode,
) -> None:
    monkeypatch.setattr(support, "require_prerequisites", lambda: None)
    pytester.makeini("[pytest]\nasyncio_default_fixture_loop_scope = function")
    pytester.makepyfile(body)
    result = pytester.runpytest_inprocess("-q", plugins=[support.RequiredSecurityScanners()])
    assert result.ret == expected
    if expected is pytest.ExitCode.TESTS_FAILED:
        result.stdout.fnmatch_lines(["*Required security integration skipped*"])
