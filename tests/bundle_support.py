"""Helpers for tests that run the default quality bundle through the real host."""

from __future__ import annotations

import os
import stat
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from sarasec.config.schema import Manifest
from sarasec.core.executor import CommandPolicy, sandbox_available
from sarasec.core.planner import Context, build_plan
from sarasec.core.runner import execute_plan
from sarasec.core.store import Store
from sarasec.findings.models import ModuleResult, RunRecord
from sarasec.plugins.adapter import merged_adapters
from sarasec.plugins.package import package_digest
from sarasec.plugins.registry import PluginRegistry, load_registry, register_package

ROOT = Path(__file__).resolve().parent.parent
QUALITY_DIR = ROOT / "src" / "sarasec" / "bundle" / "quality"
SECURITY_DIR = ROOT / "src" / "sarasec" / "bundle" / "security"
PLUGIN_ID = "org.sarasec.quality"
SECURITY_ID = "org.sarasec.security"
PLUGINS = {
    "quality": PLUGIN_ID,
    "security": SECURITY_ID,
    "ai": SECURITY_ID,
    "signals": SECURITY_ID,
    "assist": SECURITY_ID,
}
CLOCK = lambda: "2026-01-01T00:00:00+00:00"  # noqa: E731


NO_SANDBOX = sys.platform == "win32" or not sandbox_available()
needs_sandbox = pytest.mark.skipif(NO_SANDBOX, reason="network checks need the OS sandbox")


def registry_with_bundle(tmp_path: Path) -> PluginRegistry:
    store = Store(tmp_path / "store")
    for plugin_id, directory in ((PLUGIN_ID, QUALITY_DIR), (SECURITY_ID, SECURITY_DIR)):
        if store.get_plugin(plugin_id) is None:
            register_package(store, directory, package_digest(directory))
    return load_registry(store)


def manifest(
    key: str,
    settings: dict[str, Any] | None = None,
    *,
    mode: str = "audit",
    ingest: str = "on",
    languages: tuple[str, ...] = ("python", "typescript"),
    dynamic: dict[str, Any] | None = None,
) -> Manifest:
    """``dynamic`` opts the target into network tests: ``environments`` and ``network_tests``."""
    check_id = key
    if "/" not in key:
        group, local = key.split(".", 1)
        check_id = f"{PLUGINS[group]}/{local}"
    extra: dict[str, Any] = {}
    target: dict[str, Any] = {
        "id": "demo",
        "repository": "example-org/demo",
        "languages": languages,
    }
    if dynamic is not None:
        target["environments"] = dynamic["environments"]
        extra["execution"] = {"network": "allowed"}
        extra["network_tests"] = dynamic["network_tests"]
    return Manifest.model_validate(
        {
            "schema_version": 1,
            "target": target,
            **extra,
            "profiles": {"p": [key]},
            "plugin_checks": {check_id: {"mode": mode, "settings": settings or {}}},
            "integrations": {"ci_artifact_ingest": {"mode": ingest}},
        }
    )


def run_key(
    tmp_path: Path,
    repo: Path,
    key: str,
    settings: dict[str, Any] | None = None,
    *,
    mode: str = "audit",
    ingest: str = "on",
    bin_dir: Path | None = None,
    search_path: str | None = None,
    registry: PluginRegistry | None = None,
    context: Context = Context.LOCAL,
    dynamic: dict[str, Any] | None = None,
    sandbox: bool = False,
    cancel: threading.Event | None = None,
    head_sha: str | None = None,
) -> RunRecord:
    registry = registry or registry_with_bundle(tmp_path)
    m = manifest(key, settings, mode=mode, ingest=ingest, dynamic=dynamic)
    plan = build_plan(m, "0" * 64, "p", context, registry)
    search = search_path or os.environ.get("PATH", os.defpath)
    if bin_dir is not None and search_path is None:
        search = f"{bin_dir}{os.pathsep}{search}"
    # Network checks run only inside the sandbox: the host's egress broker is the sole way out.
    policy = CommandPolicy(frozenset(), search_path=search, sandbox=sandbox or dynamic is not None)
    return execute_plan(
        plan,
        m,
        repo,
        merged_adapters({}, plan, m, registry),
        policy=policy,
        clock=CLOCK,
        cancel=cancel,
        head_sha=head_sha,
    )


def python_only_path(root: Path) -> str:
    """A PATH holding only ``python3``, so every external tool is missing (POSIX only)."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "python3").symlink_to(sys.executable)
    return str(root)


def module_of(record: RunRecord) -> ModuleResult:
    assert len(record.modules) == 1
    return record.modules[0]


def fake_tool(bin_dir: Path, name: str, body: str) -> None:
    """A synthetic stand-in for an external tool (POSIX only): a Python script on PATH."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    path = bin_dir / name
    path.write_text("#!/usr/bin/env python3\nimport sys\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
