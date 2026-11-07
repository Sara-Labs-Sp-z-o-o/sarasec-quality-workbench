from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "examples" / "targets" / "demo" / "sarasec.yaml"


@pytest.fixture
def demo_manifest() -> Path:
    return DEMO


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    monkeypatch.setenv("SARASEC_HOME", str(home))
    return home
