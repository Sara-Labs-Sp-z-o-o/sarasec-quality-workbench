from __future__ import annotations

import pytest

from sarasec.policy.waivers import path_matches


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("src/legacy/a.py", "src/legacy/a.py", True),
        ("src/legacy/a.py", "src/legacy/b.py", False),
        ("src/*.py", "src/a.py", True),
        ("src/*.py", "src/sub/a.py", False),
        ("src/**", "src/a/b/c.py", True),
        ("src/**/c.py", "src/c.py", True),
        ("src/**/c.py", "src/a/b/c.py", True),
        ("src/**/c.py", "src/a/b/d.py", False),
        ("src/a?.py", "src/ab.py", True),
        ("src/a?.py", "src/a/.py", False),
        ("src/a.py", "src/a.pyc", False),
        ("src/a.py", "xsrc/a.py", False),
        ("src/a+b.py", "src/a+b.py", True),
        ("src/[ab].py", "src/[ab].py", True),
        ("src/[ab].py", "src/a.py", False),
    ],
)
def test_path_globs(pattern: str, path: str, expected: bool) -> None:
    assert path_matches(pattern, path) is expected
