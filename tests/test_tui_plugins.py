"""Plugin-backed module drafts use the shared registry and validation."""

from pathlib import Path

import pytest

from sarasec.config.loader import load_manifest
from sarasec.core.store import Store
from sarasec.plugins.config import CheckConfigError
from sarasec.plugins.package import package_digest
from sarasec.plugins.registry import load_registry, register_package
from sarasec.tui.modules import ModuleDraft


def test_plugin_draft_uses_descriptor_modes_and_validation(tmp_path: Path) -> None:
    package = Path("src/sarasec/bundle/quality").resolve()
    store = Store(tmp_path / "state")
    register_package(store, package, package_digest(package))
    registry = load_registry(store)
    manifest = load_manifest(Path("examples/targets/demo/sarasec.yaml")).manifest
    draft = ModuleDraft(manifest, registry)
    key = "org.sarasec.quality/coverage"
    assert draft.mode(key) == ("audit", "default")
    draft.cycle(key)
    assert draft.mode(key) == ("gate", "draft")
    draft.set_plugin_settings(key, {"min_line_percent": 80})
    draft.validate()
    assert draft.manifest().plugin_checks[key].settings["min_line_percent"] == 80
    with pytest.raises(CheckConfigError):
        draft.set_plugin_settings(key, {"min_line_percent": 101})
    assert draft.manifest().plugin_checks[key].settings["min_line_percent"] == 80
    draft.reset()
    assert draft.diff() == ""
