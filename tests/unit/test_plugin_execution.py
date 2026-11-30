# ruff: noqa: E501
"""E-BPR02b: plugin checks run through the bounded runner. All plugins here are synthetic."""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from sarasec.cli.app import app
from sarasec.config.schema import Manifest
from sarasec.core import executor
from sarasec.core.executor import CommandPolicy, sandbox_available
from sarasec.core.planner import Context, PlanError, PlanStatus, build_plan
from sarasec.core.runner import execute_plan
from sarasec.core.store import Store
from sarasec.findings.models import ModuleStatus, RunRecord, RunStatus
from sarasec.plugins import package as package_module
from sarasec.plugins.adapter import merged_adapters, parse_output
from sarasec.plugins.package import PackageError, copy_package, package_digest
from sarasec.plugins.registry import PluginRegistry, load_registry, register_package

PLUGIN = "org.example.scanner"
CHECK = f"{PLUGIN}/scan"
POLICY = CommandPolicy(frozenset(), sandbox=False)
CLOCK = lambda: "2026-01-01T00:00:00+00:00"  # noqa: E731

HEADER = """
import json, os, pathlib, sys
cfg = json.loads(os.environ["SARASEC_CHECK_CONFIG"])
check = os.environ["SARASEC_CHECK_ID"]
"""

GOOD = (
    HEADER
    + """
files = sorted(pathlib.Path.cwd().rglob("*.py"))
findings = []
for p in files:
    for n, line in enumerate(p.read_text().splitlines(), 1):
        if "TODO" in line:
            findings.append({
                "rule_id": "T1", "category": "quality", "severity": "low",
                "confidence": "high", "path": str(p.relative_to(pathlib.Path.cwd())),
                "message": "todo left in code", "span": {"line_start": n}, "context": line,
            })
print(json.dumps({
    "protocol": 1, "check": check, "findings": findings[: cfg["limit"]],
    "coverage": {"analyzed": len(files), "unit": "files", "detail": "limit=%d" % cfg["limit"]},
    "tool_version": "1.2.3", "scanner_versions": {"scan-tool": "1.2.3"},
}))
"""
)


def emit(extra: str = "", output: str | None = None) -> str:
    body = output or (
        'json.dumps({"protocol": 1, "check": check, "findings": [], "coverage": {"analyzed": 1}})'
    )
    return HEADER + extra + f"\nprint({body})\n"


def make_plugin(
    root: Path,
    script: str = GOOD,
    *,
    check: dict[str, Any] | None = None,
    min_minor: int = 1,
) -> Path:
    root.mkdir(parents=True)
    (root / "check.py").write_text(script)
    descriptor = {
        "schema_version": 1,
        "plugin_id": PLUGIN,
        "plugin_version": "1.0.0",
        "host_api": {"major": 1, "min_minor": min_minor},
        "title": "Synthetic scanner",
        "publisher": "Example Org (synthetic)",
        "documentation": "https://example.org/scanner",
        "license": "MIT",
        "checks": [
            {
                "id": "scan",
                "title": "Scan",
                "category": "quality",
                "kind": "deterministic",
                "contexts": ["local", "manual"],
                "modes": ["off", "audit", "gate"],
                "default_mode": "audit",
                "config": {
                    "version": 1,
                    "options": {
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 50}
                    },
                },
                "entrypoint": {"script": "check.py"},
                "resources": {"timeout_s": 20, "max_output_bytes": 200_000},
                **(check or {}),
            }
        ],
    }
    (root / "sarasec-plugin.yaml").write_text(yaml.safe_dump(descriptor, sort_keys=False))
    return root


def manifest(**extra: Any) -> Manifest:
    data: dict[str, Any] = {
        "schema_version": 1,
        "target": {"id": "demo", "repository": "example-org/demo", "languages": ["python"]},
        "profiles": {"p": [CHECK]},
    }
    data.update(extra)
    return Manifest.model_validate(data)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    r.mkdir()
    (r / "a.py").write_text("x = 1  # TODO fix\n")
    (r / "b.py").write_text("y = 2\n")
    return r


@pytest.fixture
def store(tmp_path: Path) -> Store:
    return Store(tmp_path / "store")


def register(store: Store, pkg: Path) -> PluginRegistry:
    register_package(store, pkg, package_digest(pkg))
    return load_registry(store)


def run(
    m: Manifest,
    registry: PluginRegistry,
    repo: Path,
    *,
    profile: str = "p",
    context: Context = Context.LOCAL,
    policy: CommandPolicy = POLICY,
    cancel: threading.Event | None = None,
) -> RunRecord:
    plan = build_plan(m, "0" * 64, profile, context, registry)
    adapters = merged_adapters({}, plan, m, registry)
    return execute_plan(plan, m, repo, adapters, policy=policy, clock=CLOCK, cancel=cancel)


def only(record: RunRecord):  # type: ignore[no-untyped-def]
    assert len(record.modules) == 1
    return record.modules[0]


def test_native_windows_reports_sandbox_limitation_before_missing_tool(
    tmp_path: Path, store: Store, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(executor, "IS_WINDOWS", True)
    pkg = make_plugin(tmp_path / "pkg", check={"tools": [{"name": "no-such-tool-xyz"}]})
    registry = register(store, pkg)
    result = only(run(manifest(), registry, repo, policy=CommandPolicy(frozenset())))
    assert result.status is ModuleStatus.ERROR
    assert "cannot confine the command on native Windows" in (result.reason or "")


# ---- happy path and provenance ---------------------------------------------------------


def test_plugin_check_runs_and_records_provenance(tmp_path: Path, store: Store, repo: Path) -> None:
    pkg = make_plugin(tmp_path / "pkg")
    registry = register(store, pkg)
    m = manifest(plugin_checks={CHECK: {"mode": "audit", "settings": {"limit": 7}}})
    record = run(m, registry, repo)
    module = only(record)
    assert module.status is ModuleStatus.FINDINGS and record.status is RunStatus.PASSED
    assert [f.path for f in module.findings] == ["a.py"]
    assert module.findings[0].engine == CHECK and module.engine_version == "1.2.3"
    assert module.coverage and module.coverage.analyzed == 2
    assert module.coverage.detail == "limit=7", "validated settings must reach the plugin"
    assert module.plugin is not None
    assert module.plugin.plugin_id == PLUGIN and module.plugin.check_id == CHECK
    assert module.plugin.package_digest == package_digest(pkg)
    assert module.plugin.host_api == "1.1"
    assert record.scanner_versions["scan-tool"] == "1.2.3"


def test_default_mode_and_settings_apply_without_manifest_entry(
    tmp_path: Path, store: Store, repo: Path
) -> None:
    registry = register(store, make_plugin(tmp_path / "pkg"))
    module = only(run(manifest(), registry, repo))
    assert module.mode == "audit" and module.coverage and module.coverage.detail == "limit=50"


def test_gate_findings_are_not_a_pass(tmp_path: Path, store: Store, repo: Path) -> None:
    registry = register(store, make_plugin(tmp_path / "pkg"))
    record = run(manifest(plugin_checks={CHECK: {"mode": "gate"}}), registry, repo)
    assert only(record).status is ModuleStatus.FINDINGS
    assert record.status is RunStatus.INCOMPLETE


def test_report_digest_is_reproducible(tmp_path: Path, store: Store, repo: Path) -> None:
    registry = register(store, make_plugin(tmp_path / "pkg"))
    assert (
        run(manifest(), registry, repo).report_digest
        == run(manifest(), registry, repo).report_digest
    )


def test_plugin_checks_do_not_change_builtin_plan_digests(tmp_path: Path, store: Store) -> None:
    m = manifest(profiles={"p": ["quality.ruff"]})
    assert (
        build_plan(m, "0" * 64, "p", Context.LOCAL).digest
        == build_plan(
            m, "0" * 64, "p", Context.LOCAL, register(store, make_plugin(tmp_path / "pkg"))
        ).digest
    )


def test_plugin_changes_the_plan_digest(tmp_path: Path, store: Store) -> None:
    registry = register(store, make_plugin(tmp_path / "pkg"))
    a = build_plan(
        manifest(plugin_checks={CHECK: {"mode": "audit", "settings": {"limit": 1}}}),
        "0" * 64,
        "p",
        Context.LOCAL,
        registry,
    )
    b = build_plan(
        manifest(plugin_checks={CHECK: {"mode": "audit", "settings": {"limit": 2}}}),
        "0" * 64,
        "p",
        Context.LOCAL,
        registry,
    )
    assert a.digest != b.digest


# ---- invalid or unusable plans ---------------------------------------------------------


def test_unregistered_check_is_incomplete(store: Store, repo: Path) -> None:
    module = only(run(manifest(), load_registry(store), repo))
    assert module.status is ModuleStatus.INCOMPLETE and "not registered" in (module.reason or "")


def test_disabled_check_is_disabled_even_when_unregistered(store: Store, repo: Path) -> None:
    module = only(run(manifest(plugin_checks={CHECK: {"mode": "off"}}), load_registry(store), repo))
    assert module.status is ModuleStatus.DISABLED


def test_disallowed_mode_is_a_plan_error(tmp_path: Path, store: Store) -> None:
    registry = register(store, make_plugin(tmp_path / "pkg"))
    with pytest.raises(PlanError, match="mode 'advisory' is not allowed"):
        build_plan(
            manifest(plugin_checks={CHECK: {"mode": "advisory"}}),
            "0" * 64,
            "p",
            Context.LOCAL,
            registry,
        )


def test_invalid_settings_are_a_plan_error(tmp_path: Path, store: Store) -> None:
    registry = register(store, make_plugin(tmp_path / "pkg"))
    m = manifest(plugin_checks={CHECK: {"mode": "audit", "settings": {"limit": 1000, "nope": 1}}})
    with pytest.raises(PlanError, match="outside|unknown setting"):
        build_plan(m, "0" * 64, "p", Context.LOCAL, registry)


def test_unsupported_context_is_not_applicable(tmp_path: Path, store: Store, repo: Path) -> None:
    registry = register(store, make_plugin(tmp_path / "pkg"))
    record = run(manifest(), registry, repo, context=Context.PULL_REQUEST)
    assert only(record).status is ModuleStatus.NOT_APPLICABLE
    assert record.status is RunStatus.INCOMPLETE, "nothing verified is never a pass"


def test_network_permission_is_requested_not_granted(
    tmp_path: Path, store: Store, repo: Path
) -> None:
    registry = register(
        store, make_plugin(tmp_path / "pkg", check={"permissions": {"network": True}})
    )
    plan = build_plan(
        manifest(
            execution={"network": "allowed", "default_profile": "p"},
            network_tests={"allowed_environments": ["staging"]},
        ),
        "0" * 64,
        "p",
        Context.LOCAL,
        registry,
    )
    assert plan.entries[0].status is PlanStatus.BLOCKED_NETWORK
    assert only(run(manifest(), registry, repo)).status is ModuleStatus.SKIPPED


def test_a_host_that_cannot_confine_the_network_blocks_the_check(
    tmp_path: Path, store: Store, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sarasec.core import planner

    registry = register(
        store, make_plugin(tmp_path / "pkg", check={"permissions": {"network": True}})
    )
    granted = manifest(
        target={
            "id": "demo",
            "repository": "example-org/demo",
            "languages": ["python"],
            "environments": ["isolated_test"],
        },
        execution={"network": "allowed"},
        network_tests={
            "allowed_environments": ["isolated_test"],
            "allowed_hosts": ["127.0.0.1:8000"],
        },
    )
    assert build_plan(granted, "0" * 64, "p", Context.LOCAL, registry).entries[0].status is (
        PlanStatus.PLANNED
    )
    monkeypatch.setattr(planner, "egress_support", lambda: "no sandbox on this platform")
    entry = build_plan(granted, "0" * 64, "p", Context.LOCAL, registry).entries[0]
    assert entry.status is PlanStatus.BLOCKED_NETWORK
    assert "cannot confine" in (entry.reason or "") and "no sandbox on this platform" in (
        entry.reason or ""
    )


def test_check_without_entrypoint_cannot_run(tmp_path: Path, store: Store, repo: Path) -> None:
    pkg = make_plugin(tmp_path / "pkg")
    data = yaml.safe_load((pkg / "sarasec-plugin.yaml").read_text())
    del data["checks"][0]["entrypoint"]
    (pkg / "sarasec-plugin.yaml").write_text(yaml.safe_dump(data, sort_keys=False))
    module = only(run(manifest(), register(store, pkg), repo))
    assert module.status is ModuleStatus.INCOMPLETE and "no entrypoint" in (module.reason or "")


def test_missing_tool_is_incomplete(tmp_path: Path, store: Store, repo: Path) -> None:
    pkg = make_plugin(tmp_path / "pkg", check={"tools": [{"name": "no-such-tool-xyz"}]})
    module = only(run(manifest(), register(store, pkg), repo))
    assert module.status is ModuleStatus.INCOMPLETE and "no-such-tool-xyz" in (module.reason or "")


# ---- package integrity -----------------------------------------------------------------


def test_changed_package_is_unavailable_not_run(tmp_path: Path, store: Store, repo: Path) -> None:
    pkg = make_plugin(tmp_path / "pkg")
    register_package(store, pkg, package_digest(pkg))
    (pkg / "check.py").write_text(emit("raise SystemExit(0)"))
    module = only(run(manifest(), load_registry(store), repo))
    assert module.status is ModuleStatus.INCOMPLETE and "digest_mismatch" in (module.reason or "")


def test_package_changed_between_plan_and_run_is_refused(
    tmp_path: Path, store: Store, repo: Path
) -> None:
    pkg = make_plugin(tmp_path / "pkg")
    registry = register(store, pkg)
    m = manifest()
    plan = build_plan(m, "0" * 64, "p", Context.LOCAL, registry)
    adapters = merged_adapters({}, plan, m, registry)
    (pkg / "check.py").write_text(emit("open('/dev/null')"))
    record = execute_plan(plan, m, repo, adapters, policy=POLICY, clock=CLOCK)
    module = only(record)
    assert module.status is ModuleStatus.ERROR and "changed since registration" in (
        module.reason or ""
    )


BYTECODE_CHECK = (
    HEADER
    + """
import helper
try:
    import sideload
    side = sideload.VALUE
except ImportError:
    side = "absent"
print(json.dumps({"protocol": 1, "check": check, "findings": [],
                  "coverage": {"analyzed": 1, "detail": helper.VALUE + "/" + side}}))
"""
)


def _cache_path(python: str, source: Path) -> Path:
    """Where *that* interpreter would look for the cache of ``source``. The name carries the
    interpreter's version tag, so it must not be computed by the interpreter running pytest: the
    ``python3`` on PATH can be another version (as on a Windows runner)."""
    code = "import importlib.util,sys; print(importlib.util.cache_from_source(sys.argv[1]))"
    out = subprocess.run(
        [python, "-c", code, str(source)], capture_output=True, text=True, check=True
    ).stdout
    return Path(out.strip())


def _compile_to(python: str, source: Path, cfile: Path) -> None:
    cfile.parent.mkdir(parents=True, exist_ok=True)
    code = "import py_compile,sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)"
    subprocess.run([python, "-c", code, str(source), str(cfile)], check=True)


def test_planted_bytecode_is_never_loaded(tmp_path: Path, store: Store, repo: Path) -> None:
    """The digest ignores bytecode, so the interpreter must never be able to read it."""
    python = shutil.which("python3", path=POLICY.search_path)
    assert python is not None
    pkg = make_plugin(tmp_path / "pkg", BYTECODE_CHECK)
    helper = pkg / "helper.py"
    helper.write_text('VALUE = "reviewed"\n')
    digest = package_digest(pkg)
    registry = register(store, pkg)

    # A timestamp-valid cache for helper.py that holds different code (same size and mtime).
    evil = tmp_path / "evil.py"
    evil.write_text('VALUE = "poisoned"\n')
    os.utime(evil, ns=(helper.stat().st_atime_ns, helper.stat().st_mtime_ns))
    cache = _cache_path(python, helper)
    _compile_to(python, evil, cache)
    # And a sourceless module that exists only as bytecode.
    side_src = tmp_path / "sideload.py"
    side_src.write_text('VALUE = "poisoned"\n')
    _compile_to(python, side_src, pkg / "sideload.pyc")

    # Control: the plain interpreter really would load both from the package directory.
    control = subprocess.run(
        [python, "-c", "import helper, sideload; print(helper.VALUE, sideload.VALUE)"],
        cwd=pkg,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert control == ["poisoned", "poisoned"]
    assert package_digest(pkg) == digest, "bytecode must not be part of the digest"

    module = only(run(manifest(), registry, repo))
    assert module.status is ModuleStatus.PASSED, module.reason
    assert module.coverage and module.coverage.detail == "reviewed/absent"


def _copied_bytes(root: Path) -> int:
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file())


def test_copy_enforces_the_byte_limit_while_copying(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "big.bin").write_bytes(b"x" * 10_000)
    with pytest.raises(PackageError, match="too large"):
        copy_package(src, tmp_path / "dest", max_bytes=1_000)
    assert _copied_bytes(tmp_path / "dest") <= 1_000


def test_copy_enforces_the_file_limit_while_copying(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "sub").mkdir(parents=True)
    for n in range(5):
        (src / "sub" / f"f{n}.py").write_text("x = 1\n")
    with pytest.raises(PackageError, match="more than 3 files"):
        copy_package(src, tmp_path / "dest", max_files=3)
    assert len(list((tmp_path / "dest").rglob("*.py"))) <= 3


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_copy_refuses_symlinks(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "real.py").write_text("x = 1\n")
    (src / "link.py").symlink_to(src / "real.py")
    with pytest.raises(PackageError, match="symlink"):
        copy_package(src, tmp_path / "dest")


def test_package_grown_past_the_limit_is_refused_before_running(
    tmp_path: Path, store: Store, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pkg = make_plugin(tmp_path / "pkg")
    registry = register(store, pkg)
    (pkg / "padding.bin").write_bytes(b"x" * 5_000)
    monkeypatch.setattr(package_module, "MAX_TOTAL_BYTES", 4_000)
    module = only(run(manifest(), registry, repo))
    assert module.status is ModuleStatus.ERROR and "too large" in (module.reason or "")


# ---- output validation -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("script", "why"),
    [
        (emit(output='"not json {"'), "valid JSON"),
        (emit(output="json.dumps([1, 2])"), "must be a JSON object"),
        (
            emit(
                output='json.dumps({"protocol": 1, "check": check, "findings": [], "coverage": {"analyzed": 1}, "extra": 1})'
            ),
            "extra",
        ),
        (
            emit(
                output='json.dumps({"protocol": 2, "check": check, "findings": [], "coverage": {"analyzed": 1}})'
            ),
            "protocol",
        ),
        (
            emit(
                output='json.dumps({"protocol": 1, "check": "other", "findings": [], "coverage": {"analyzed": 1}})'
            ),
            "expected 'scan'",
        ),
        (
            emit(
                output='json.dumps({"protocol": 1, "check": check, "findings": [{"rule_id": "R", "category": "q", "severity": "urgent", "confidence": "high", "path": "a.py", "message": "m"}], "coverage": {"analyzed": 1}})'
            ),
            "severity",
        ),
        (
            emit(
                output='json.dumps({"protocol": 1, "check": check, "findings": [{"rule_id": "R", "category": "q", "severity": "low", "confidence": "high", "path": "a.py", "message": "m", "verification_status": "verified"}], "coverage": {"analyzed": 1}})'
            ),
            "verification_status",
        ),
        (
            emit(
                output='json.dumps({"protocol": 1, "check": check, "findings": [{"rule_id": "R", "category": "q", "severity": "low", "confidence": "high", "path": "a.py", "message": "m"}] * 1001, "coverage": {"analyzed": 1}})'
            ),
            "findings",
        ),
        (
            emit(
                output='json.dumps({"protocol": 1, "check": check, "findings": [], "coverage": {"analyzed": -1}})'
            ),
            "analyzed",
        ),
        (emit(extra="print('banner')"), "valid JSON"),
        ("", "valid JSON"),
    ],
)
def test_malformed_output_is_an_error(
    tmp_path: Path, store: Store, repo: Path, script: str, why: str
) -> None:
    registry = register(store, make_plugin(tmp_path / "pkg", script))
    record = run(manifest(), registry, repo)
    module = only(record)
    assert module.status is ModuleStatus.ERROR and not module.findings
    assert why in (module.reason or ""), module.reason
    assert record.status is RunStatus.INCOMPLETE


@pytest.mark.parametrize(
    "document",
    [
        '{"protocol":true,"check":"scan","findings":[],"coverage":{"analyzed":1}}',
        '{"protocol":"1","check":"scan","findings":[],"coverage":{"analyzed":1}}',
        '{"protocol":1.0,"check":"scan","findings":[],"coverage":{"analyzed":1}}',
        '{"protocol":1,"check":"scan","findings":[],"coverage":{"analyzed":true}}',
        '{"protocol":1,"check":"scan","findings":[],"coverage":{"analyzed":"1"}}',
        '{"protocol":1,"check":"scan","findings":[],"coverage":{"analyzed":1.0}}',
        '{"protocol":1,"check":"scan","findings":[{"rule_id":"R","category":"q","severity":"low",'
        '"confidence":"high","path":"a.py","message":"m","span":{"line_start":true}}],'
        '"coverage":{"analyzed":1}}',
        '{"protocol":1,"check":"scan","findings":[{"rule_id":"R","category":"q","severity":"low",'
        '"confidence":"high","path":"a.py","message":"m","span":{"line_start":"3"}}],'
        '"coverage":{"analyzed":1}}',
    ],
)
def test_parse_output_rejects_coerced_integers(document: str) -> None:
    assert isinstance(parse_output(document.encode(), "scan"), str)


def test_parse_output_accepts_a_minimal_document() -> None:
    out = parse_output(
        b'{"protocol":1,"check":"scan","findings":[],"coverage":{"analyzed":0}}', "scan"
    )
    assert not isinstance(out, str) and out.coverage.analyzed == 0


def test_zero_coverage_is_incomplete(tmp_path: Path, store: Store, repo: Path) -> None:
    script = emit(
        output='json.dumps({"protocol": 1, "check": check, "findings": [], "coverage": {"analyzed": 0}})'
    )
    module = only(run(manifest(), register(store, make_plugin(tmp_path / "pkg", script)), repo))
    assert module.status is ModuleStatus.INCOMPLETE


def _n_findings(count: int) -> str:
    return emit(
        extra=(
            "findings = [{'rule_id': 'T1', 'category': 'q', 'severity': 'low',"
            " 'confidence': 'high', 'path': 'a.py', 'message': 'm' + str(i),"
            f" 'context': 'c' + str(i)}} for i in range({count})]\n"
        ),
        output='json.dumps({"protocol": 1, "check": check, "findings": findings, "coverage": {"analyzed": 3}})',
    )


def test_a_result_at_the_finding_limit_is_incomplete_not_complete(
    tmp_path: Path, store: Store, repo: Path
) -> None:
    registry = register(store, make_plugin(tmp_path / "pkg", _n_findings(1000)))
    module = only(run(manifest(), registry, repo))
    assert module.status is ModuleStatus.INCOMPLETE
    assert "finding limit of 1000 reached" in (module.reason or "")
    assert len(module.findings) == 1000, "what was reported is kept"


def test_a_result_below_the_finding_limit_is_complete(
    tmp_path: Path, store: Store, repo: Path
) -> None:
    registry = register(store, make_plugin(tmp_path / "pkg", _n_findings(999)))
    module = only(run(manifest(), registry, repo))
    assert module.status is ModuleStatus.FINDINGS and len(module.findings) == 999


def test_clean_run_with_coverage_passes(tmp_path: Path, store: Store, repo: Path) -> None:
    registry = register(store, make_plugin(tmp_path / "pkg", emit()))
    record = run(manifest(), registry, repo)
    assert only(record).status is ModuleStatus.PASSED and record.status is RunStatus.PASSED


@pytest.mark.parametrize(
    ("stderr", "visible", "secret"),
    [
        (
            "boom \x1b[31mred\x1b[0m token=sk-abcdefghijklmnopqrstuvwxyz\n",
            "boom",
            "sk-abcdefghijklmnopqrstuvwxyz",
        ),
        ("api_key=synthetic_tail_value " + "d" * 178, "d" * 20, "synthetic_tail_value"),
        (
            "d" * 8192 + " synthetic_large_stderr_value",
            "stderr exceeded the diagnostic limit",
            "synthetic_large_stderr_value",
        ),
    ],
)
def test_nonzero_exit_is_an_error_with_a_sanitized_excerpt(
    tmp_path: Path, store: Store, repo: Path, stderr: str, visible: str, secret: str
) -> None:
    script = emit(extra=f"sys.stderr.write({stderr!r}); sys.exit(3)")
    module = only(run(manifest(), register(store, make_plugin(tmp_path / "pkg", script)), repo))
    assert module.status is ModuleStatus.ERROR
    reason = module.reason or ""
    assert "status 3" in reason and visible in reason
    assert "\x1b" not in reason and secret not in reason


def test_secrets_in_findings_are_redacted(tmp_path: Path, store: Store, repo: Path) -> None:
    script = emit(
        output='json.dumps({"protocol": 1, "check": check, "coverage": {"analyzed": 1}, "findings": [{"rule_id": "R", "category": "q", "severity": "low", "confidence": "high", "path": "../../etc/passwd", "message": "key AKIAABCDEFGHIJKLMNOP leaked", "evidence": "password=hunter2"}]})'
    )
    module = only(run(manifest(), register(store, make_plugin(tmp_path / "pkg", script)), repo))
    f = module.findings[0]
    assert f.path == "<unsafe-path>" and "AKIAABCDEFGHIJKLMNOP" not in f.message
    assert "hunter2" not in (f.evidence_excerpt or "")
    assert f.verification_status.value == "review_required"


def test_oversized_output_is_rejected(tmp_path: Path, store: Store, repo: Path) -> None:
    pkg = make_plugin(
        tmp_path / "pkg",
        emit(extra="sys.stdout.write('x' * 500_000)"),
        check={"resources": {"timeout_s": 20, "max_output_bytes": 1000}},
    )
    module = only(run(manifest(), register(store, pkg), repo))
    assert module.status is ModuleStatus.ERROR and "exceeded" in (module.reason or "")


def test_timeout_is_an_error(tmp_path: Path, store: Store, repo: Path) -> None:
    pkg = make_plugin(
        tmp_path / "pkg",
        emit(extra="time.sleep(30)").replace("import json", "import time, json"),
        check={"resources": {"timeout_s": 1, "max_output_bytes": 1000}},
    )
    started = time.monotonic()
    module = only(run(manifest(), register(store, pkg), repo))
    assert module.status is ModuleStatus.ERROR and "timed out" in (module.reason or "")
    assert time.monotonic() - started < 15


def test_cancellation_stops_a_running_plugin(tmp_path: Path, store: Store, repo: Path) -> None:
    pkg = make_plugin(
        tmp_path / "pkg", emit(extra="time.sleep(30)").replace("import json", "import time, json")
    )
    registry = register(store, pkg)
    cancel = threading.Event()
    threading.Timer(1.0, cancel.set).start()
    started = time.monotonic()
    record = run(manifest(), registry, repo, cancel=cancel)
    assert only(record).status is ModuleStatus.CANCELLED and record.status is RunStatus.CANCELLED
    assert time.monotonic() - started < 15


# ---- read-only target ------------------------------------------------------------------


def test_a_plugin_that_modifies_the_checkout_is_an_error(
    tmp_path: Path, store: Store, repo: Path
) -> None:
    script = emit(extra="pathlib.Path('planted.txt').write_text('x')")
    module = only(run(manifest(), register(store, make_plugin(tmp_path / "pkg", script)), repo))
    assert module.status is ModuleStatus.ERROR and "modified" in (module.reason or "")


@pytest.mark.skipif(not sandbox_available(), reason="no OS sandbox on this host")
@pytest.mark.security_integration
def test_the_sandbox_blocks_writes_to_the_checkout(
    tmp_path: Path, store: Store, repo: Path
) -> None:
    script = emit(
        extra=(
            "try:\n    pathlib.Path('planted.txt').write_text('x'); wrote = True\n"
            "except OSError:\n    wrote = False\n"
        ),
        output=(
            'json.dumps({"protocol": 1, "check": check, "coverage": {"analyzed": 1}, "findings": '
            '[{"rule_id": "W", "category": "q", "severity": "high", "confidence": "high",'
            ' "path": "a.py", "message": "write succeeded"}] if wrote else []})'
        ),
    )
    registry = register(store, make_plugin(tmp_path / "pkg", script))
    record = run(manifest(), registry, repo, policy=CommandPolicy(frozenset()))
    assert only(record).status is ModuleStatus.PASSED, only(record).reason
    assert not (repo / "planted.txt").exists()


def test_environment_is_scrubbed_and_network_proxies_are_absent(
    tmp_path: Path, store: Store, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SARASEC_TEST_SECRET", "hunter2")
    script = emit(
        output=(
            'json.dumps({"protocol": 1, "check": check, "coverage": {"analyzed": 1}, "findings": '
            '[{"rule_id": "E", "category": "q", "severity": "high", "confidence": "high",'
            ' "path": "a.py", "message": "leaked"}] if "SARASEC_TEST_SECRET" in os.environ else []})'
        )
    )
    registry = register(store, make_plugin(tmp_path / "pkg", script))
    assert only(run(manifest(), registry, repo)).status is ModuleStatus.PASSED


# ---- aliases ---------------------------------------------------------------------------


def test_a_plugin_takes_over_a_builtin_key_through_its_alias(
    tmp_path: Path, store: Store, repo: Path
) -> None:
    registry = register(store, make_plugin(tmp_path / "pkg", check={"aliases": ["quality.ruff"]}))
    m = manifest(profiles={"p": ["quality.ruff"]})
    record = run(m, registry, repo)
    module = only(record)
    assert module.key == "quality.ruff", "the stable built-in key is preserved"
    assert module.plugin is not None and module.plugin.check_id == CHECK
    assert module.status is ModuleStatus.FINDINGS


def test_alias_to_an_unavailable_plugin_is_incomplete_not_a_builtin_fallback(
    tmp_path: Path, store: Store, repo: Path
) -> None:
    pkg = make_plugin(tmp_path / "pkg", check={"aliases": ["quality.ruff"]})
    register_package(store, pkg, package_digest(pkg))
    (pkg / "check.py").write_text("changed\n")
    module = only(run(manifest(profiles={"p": ["quality.ruff"]}), load_registry(store), repo))
    assert module.status is ModuleStatus.INCOMPLETE and module.key == "quality.ruff"


def test_alias_rejects_engine_selection(tmp_path: Path, store: Store) -> None:
    registry = register(
        store, make_plugin(tmp_path / "pkg", check={"aliases": ["security.secrets"]})
    )
    m = manifest(
        profiles={"p": ["security.secrets"]},
        checks={"security": {"secrets": {"mode": "audit", "engine": "trufflehog"}}},
    )
    with pytest.raises(PlanError, match="engine selection"):
        build_plan(m, "0" * 64, "p", Context.LOCAL, registry)


# ---- manifest schema -------------------------------------------------------------------


def test_manifest_rejects_malformed_plugin_check_ids() -> None:
    with pytest.raises(ValueError, match="not <plugin-id>/<check-id>"):
        manifest(plugin_checks={"scan": {"mode": "audit"}})
    with pytest.raises(ValueError, match="unknown mode"):
        manifest(plugin_checks={CHECK: {"mode": "maximum"}})
    with pytest.raises(ValueError, match="unknown module"):
        manifest(profiles={"p": ["not-a-module"]})


def test_yaml_off_is_accepted_for_plugin_checks() -> None:
    assert manifest(plugin_checks={CHECK: {"mode": False}}).plugin_checks[CHECK].mode == "off"


# ---- CLI -------------------------------------------------------------------------------


def test_cli_end_to_end(tmp_path: Path, repo: Path) -> None:
    cli = CliRunner()
    pkg = make_plugin(tmp_path / "pkg")
    added = cli.invoke(app, ["plugins", "add", str(pkg), "--digest", package_digest(pkg)])
    assert added.exit_code == 0, added.output
    manifest_path = tmp_path / "sarasec.yaml"
    manifest_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "target": {"id": "demo", "repository": "example-org/demo", "languages": ["python"]},
                "profiles": {"p": [CHECK]},
                "plugin_checks": {CHECK: {"mode": "audit", "settings": {"limit": 3}}},
            }
        )
    )
    planned = cli.invoke(
        app, ["plan", "--manifest", str(manifest_path), "--profile", "p", "--json"]
    )
    assert planned.exit_code == 0, planned.output
    assert package_digest(pkg) in planned.output and '"config_digest"' in planned.output
    ran = cli.invoke(
        app, ["run", "--manifest", str(manifest_path), "--repo", str(repo), "--profile", "p"]
    )
    assert f"[{PLUGIN} 1.0.0]" in ran.output
    if sandbox_available():
        assert ran.exit_code == 0, ran.output
        assert "findings=1" in ran.output
    else:
        # No confinement on this host (e.g. Windows): the plugin must not run unconfined.
        assert ran.exit_code == 2, ran.output
        assert "cannot confine the command" in ran.output and "findings=0" in ran.output
    manifest_path.write_text(manifest_path.read_text().replace("limit: 3", "limit: 0"))
    bad = cli.invoke(
        app, ["run", "--manifest", str(manifest_path), "--repo", str(repo), "--profile", "p"]
    )
    assert bad.exit_code == 3, bad.output
