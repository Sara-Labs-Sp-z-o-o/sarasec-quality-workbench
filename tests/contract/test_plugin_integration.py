"""E-BPR05a: one end-to-end suite for the default bundle and an independent plugin.

Every scenario runs against both subjects in ``subjects.py`` through the real CLI, the shared
planner, the bounded runner, the baseline differ and the policy engine, with synthetic tools on
``PATH``. A scenario that holds for one subject and not the other means one of them has a
privileged path, which the plugin standard forbids.
"""

from __future__ import annotations

import json
import socket
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from contract.subjects import BUNDLE, INDEPENDENT, SUBJECTS, Found, Subject
from sarasec.cli import app as cli
from sarasec.cli.app import app
from sarasec.config.loader import load_manifest
from sarasec.core.executor import CommandPolicy, sandbox_available
from sarasec.core.modules import MODULES_BY_KEY, Mode
from sarasec.core.planner import Context, build_plan
from sarasec.core.store import Store
from sarasec.findings.models import ModuleResult, ModuleStatus, RunRecord, RunStatus
from sarasec.plugins.package import package_digest
from sarasec.plugins.registry import load_registry
from sarasec.tui import run as tui_run

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="plugin checks run only where a sandbox exists"
)

runner = CliRunner()
BASE = "b" * 40
HEAD = "a" * 40
DEBT: tuple[Found, ...] = (("F401", "a.py", 1),)
WORSE: tuple[Found, ...] = (*DEBT, ("E501", "b.py", 2))


@dataclass
class Bench:
    """A private home, checkout and ``PATH`` for one scenario."""

    root: Path
    bin: Path
    repo: Path

    def tool(
        self,
        subject: Subject,
        files: int = 2,
        findings: tuple[Found, ...] = (),
        *,
        version: str | None = None,
        leak_port: int | None = None,
    ) -> None:
        """Install (or replace) the synthetic tool a subject wraps."""
        path = self.bin / subject.tool
        path.write_text(
            "#!/usr/bin/env python3\nimport sys\n"
            + subject.tool_script(files, findings, version=version, leak_port=leak_port)
        )
        path.chmod(0o755)

    def cli(self, *args: str) -> Any:
        return runner.invoke(app, list(args))

    def add(self, package: Path, *extra: str) -> Any:
        return self.cli("plugins", "add", str(package), "--digest", package_digest(package), *extra)

    def install(self, subject: Subject, version: str | None = None) -> Path:
        package = subject.copy(
            self.root / f"{subject.name}-{version or 'orig'}", plugin_version=version
        )
        result = self.add(package, "--upgrade")
        assert result.exit_code == 0, result.output
        return package

    def manifest(
        self,
        *subjects: Subject,
        mode: str = "gate",
        settings: dict[str, Any] | None = None,
        name: str = "sarasec.yaml",
    ) -> Path:
        data: dict[str, Any] = {
            "schema_version": 1,
            "target": {"id": "demo", "repository": "example-org/demo", "languages": ["python"]},
            "execution": {"default_profile": "p"},
            "profiles": {"p": [s.alias for s in subjects]},
            "plugin_checks": {
                s.check: {"mode": mode, "settings": settings or {}} for s in subjects
            },
        }
        # A built-in module that is off by default stays "disabled" in a core-only install unless
        # the manifest turns it on; without this the scenarios would not exercise it.
        for s in subjects:
            group, local = s.alias.split(".", 1)
            if MODULES_BY_KEY[s.alias].default_mode is Mode.OFF:
                data.setdefault("checks", {}).setdefault(group, {})[local] = {"mode": mode}
        path = self.root / name
        path.write_text(yaml.safe_dump(data), encoding="utf-8")
        assert self.cli("targets", "add", str(path)).exit_code == 0
        return path

    def plan(self, manifest: Path, context: str = "local") -> dict[str, Any]:
        result = self.cli("plan", "--manifest", str(manifest), "--context", context, "--json")
        assert result.exit_code == 0, result.output
        parsed: dict[str, Any] = json.loads(result.output)
        return parsed

    def run(self, manifest: Path, *extra: str) -> tuple[int, RunRecord]:
        result = self.cli(
            "run", "--manifest", str(manifest), "--repo", str(self.repo), "--json", *extra
        )
        return result.exit_code, RunRecord.model_validate_json(result.output)

    def baseline(self, manifest: Path, name: str = "base.json") -> Path:
        """Run as the base revision and keep the report the way CI would."""
        _, record = self.run(manifest, "--head", BASE)
        path = self.root / name
        path.write_text(record.model_dump_json(), encoding="utf-8")
        return path

    def head(self, manifest: Path, baseline: Path) -> tuple[int, RunRecord]:
        return self.run(manifest, "--baseline", str(baseline), "--base", BASE, "--head", HEAD)


@pytest.fixture
def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    root = tmp_path / "work"
    (root / "bin").mkdir(parents=True)
    (root / "bin" / "python3").symlink_to(sys.executable)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("import os\n")
    (repo / "b.py").write_text("x = 1\n")
    # Only the synthetic tools and python3 are visible: a real ruff must never answer for a fake.
    policy = CommandPolicy(frozenset(), search_path=str(root / "bin"), sandbox=False)
    monkeypatch.setattr(cli, "default_policy", lambda: policy)
    monkeypatch.setattr(tui_run, "CommandPolicy", lambda **_: policy)
    return Bench(root, root / "bin", repo)


def only(record: RunRecord) -> ModuleResult:
    assert len(record.modules) == 1, [m.key for m in record.modules]
    return record.modules[0]


def tree(repo: Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(repo)): p.read_bytes() for p in sorted(repo.rglob("*")) if p.is_file()
    }


each = pytest.mark.parametrize("subject", SUBJECTS, ids=lambda s: s.name)


# ---- core-only install ---------------------------------------------------------------


@each
def test_core_without_the_plugin_is_incomplete_never_green(bench: Bench, subject: Subject) -> None:
    manifest = bench.manifest(subject)
    entry = bench.plan(manifest)["modules"][0]
    assert entry["key"] == subject.alias and entry["status"] == "planned"
    assert "plugin" not in entry, "nothing is attributed to a plugin that is not installed"
    code, record = bench.run(manifest)
    assert only(record).status is ModuleStatus.INCOMPLETE
    assert record.status is RunStatus.INCOMPLETE and code == 2


@each
def test_registered_plugin_makes_the_alias_runnable(bench: Bench, subject: Subject) -> None:
    manifest = bench.manifest(subject)
    bench.tool(subject, files=2)
    package = bench.install(subject)
    entry = bench.plan(manifest)["modules"][0]
    assert entry["key"] == subject.alias and entry["status"] == "planned"
    assert entry["plugin"]["package_digest"] == package_digest(package)
    code, record = bench.run(manifest)
    module = only(record)
    assert module.key == subject.alias and module.status is ModuleStatus.PASSED
    assert module.plugin is not None and module.plugin.plugin_id == subject.plugin_id
    assert module.engine == subject.check and module.engine_version == subject.version
    assert (record.status, code) == (RunStatus.PASSED, 0)


# ---- CLI, TUI and CI use one planner and one runner ---------------------------------


@each
def test_cli_tui_and_ci_plan_identically(bench: Bench, subject: Subject) -> None:
    import asyncio

    from textual.widgets import Select

    from sarasec.tui.app import WorkbenchApp
    from sarasec.tui.models import RegistryTargetSource
    from sarasec.tui.plan import PlanScreen

    manifest = bench.manifest(subject)
    bench.install(subject)
    cli_plan = bench.plan(manifest)

    async def tui_plan() -> Any:
        app = WorkbenchApp(RegistryTargetSource(Store()))
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.press("down", "enter")
            app.query_one("#profile", Select).value = "p"
            await pilot.press("p")
            assert isinstance(app.screen, PlanScreen)
            return app.screen.plan

    tui = asyncio.run(tui_plan())
    assert tui.to_dict() == cli_plan, "the TUI preview is the CLI plan, not its own"

    ci = bench.plan(manifest, "pull_request")
    assert ci["modules"] == cli_plan["modules"], "a CI plan changes no plugin decision"
    assert ci["plan_digest"] != cli_plan["plan_digest"] and ci["context"] == "pull_request"


@each
def test_cli_tui_and_ci_runs_agree(bench: Bench, subject: Subject) -> None:
    bench.install(subject)
    bench.tool(subject, files=3, findings=DEBT)
    manifest = bench.manifest(subject, mode="audit")
    loaded = load_manifest(manifest)

    cli_code, cli_record = bench.run(manifest)
    _, ci_record = bench.run(manifest, "--context", "pull_request")
    registry = load_registry(Store())
    plan = build_plan(loaded.manifest, loaded.digest, "p", Context.LOCAL, registry)
    tui_record = tui_run.run_local_plan(
        plan, loaded.manifest, registry, Store(), bench.repo, threading.Event()
    )

    def summary(record: RunRecord) -> list[Any]:
        return [
            (m.key, m.status, [f.fingerprint for f in m.findings], m.plugin, m.coverage)
            for m in record.modules
        ]

    assert summary(cli_record) == summary(tui_record) == summary(ci_record)
    assert only(cli_record).status is ModuleStatus.FINDINGS
    assert cli_record.plan_digest == tui_record.plan_digest
    assert cli_code == 0 and cli_record.status is tui_record.status is RunStatus.PASSED


# ---- baseline and policy ---------------------------------------------------------------


@each
def test_existing_debt_passes_and_a_new_finding_blocks(bench: Bench, subject: Subject) -> None:
    bench.install(subject)
    manifest = bench.manifest(subject, mode="gate")
    bench.tool(subject, files=2, findings=DEBT)
    base = bench.baseline(manifest)

    code, record = bench.head(manifest, base)
    assert (code, record.status) == (0, RunStatus.PASSED), "known debt is tracked, not blocking"

    bench.tool(subject, files=2, findings=WORSE)
    code, record = bench.head(manifest, base)
    assert (code, record.status) == (1, RunStatus.POLICY_FAILED)
    assert record.verdict is not None
    (blocked,) = record.verdict.blocking
    assert (blocked.module, blocked.rule_id, blocked.path) == (subject.alias, "E501", "b.py")


@each
def test_gate_findings_without_a_baseline_are_incomplete(bench: Bench, subject: Subject) -> None:
    bench.install(subject)
    bench.tool(subject, files=2, findings=DEBT)
    code, record = bench.run(bench.manifest(subject, mode="gate"))
    assert (code, record.status) == (2, RunStatus.INCOMPLETE)


@each
def test_audit_findings_never_block(bench: Bench, subject: Subject) -> None:
    bench.install(subject)
    manifest = bench.manifest(subject, mode="audit")
    bench.tool(subject, files=2, findings=DEBT)
    base = bench.baseline(manifest)
    bench.tool(subject, files=2, findings=WORSE)
    code, record = bench.head(manifest, base)
    assert (code, record.status) == (0, RunStatus.PASSED)
    assert len(only(record).findings) == 2


# ---- baseline drift ----------------------------------------------------------------------


def drifted(bench: Bench, subject: Subject, change: str) -> tuple[int, RunRecord]:
    """Produce the base report, change one provenance input, then run the head against it."""
    bench.install(subject)
    manifest = bench.manifest(subject, mode="gate")
    bench.tool(subject, files=2, findings=DEBT)
    base = bench.baseline(manifest)
    if change == "plugin":
        bench.install(subject, version="1.0.1")
    elif change == "config":
        manifest = bench.manifest(subject, mode="gate", settings={"paths": ["a.py"]})
    elif change == "tool":
        bench.tool(subject, files=2, findings=DEBT, version="9.9.9")
    return bench.head(manifest, base)


@each
@pytest.mark.parametrize("change", ["plugin", "config", "tool"])
def test_drift_leaves_debt_unclassified_and_the_run_incomplete(
    bench: Bench, subject: Subject, change: str
) -> None:
    code, record = drifted(bench, subject, change)
    assert (code, record.status) == (2, RunStatus.INCOMPLETE), "drift is not a regression"
    assert record.verdict is not None and not record.verdict.blocking
    assert subject.alias in record.verdict.baseline.uncompared


@each
def test_no_drift_is_the_control(bench: Bench, subject: Subject) -> None:
    code, record = drifted(bench, subject, "none")
    assert (code, record.status) == (0, RunStatus.PASSED)
    assert not record.verdict.baseline.uncompared  # type: ignore[union-attr]


# ---- install, upgrade, removal and incompatible versions --------------------------------


@each
def test_upgrade_downgrade_and_removal_return_the_core_to_incomplete(
    bench: Bench, subject: Subject
) -> None:
    manifest = bench.manifest(subject)
    bench.tool(subject, files=2)
    first = bench.install(subject)
    digest_v1 = bench.plan(manifest)["plan_digest"]

    bench.install(subject, version="1.1.0")
    digest_v2 = bench.plan(manifest)["plan_digest"]
    assert digest_v2 != digest_v1, "another plugin build is another plan"
    assert only(bench.run(manifest)[1]).plugin.plugin_version == "1.1.0"  # type: ignore[union-attr]

    refused = bench.cli("plugins", "add", str(first), "--digest", package_digest(first))
    assert refused.exit_code == 3, "a duplicate plugin id needs an explicit --upgrade"
    assert bench.add(first, "--upgrade").exit_code == 0
    assert bench.plan(manifest)["plan_digest"] == digest_v1, (
        "reinstalling the same bytes restores the plan"
    )

    assert bench.cli("plugins", "remove", subject.plugin_id).exit_code == 0
    code, record = bench.run(manifest)
    assert (code, record.status, only(record).status) == (
        2,
        RunStatus.INCOMPLETE,
        ModuleStatus.INCOMPLETE,
    )
    assert first.is_dir(), "removal unregisters; package files stay"


@each
def test_a_package_changed_after_registration_is_not_run(bench: Bench, subject: Subject) -> None:
    manifest = bench.manifest(subject)
    bench.tool(subject, files=2)
    package = bench.install(subject)
    (package / "README.md").write_text("tampered\n")
    code, record = bench.run(manifest)
    assert (code, only(record).status) == (2, ModuleStatus.INCOMPLETE)
    assert "digest_mismatch" in (only(record).reason or "")


@each
def test_an_incompatible_host_api_is_refused_and_the_core_still_works(
    bench: Bench, subject: Subject
) -> None:
    manifest = bench.manifest(subject)
    future = subject.copy(bench.root / "future", min_minor=99)
    result = bench.add(future)
    assert result.exit_code == 3 and "host API" in result.output
    assert bench.cli("plugins", "list").output.strip() == "no plugins registered"
    code, record = bench.run(manifest)
    assert (code, only(record).status) == (2, ModuleStatus.INCOMPLETE)
    assert bench.cli("plan", "--manifest", str(manifest)).exit_code == 0


# ---- missing tools, partial coverage and failures ---------------------------------------


@each
def test_a_missing_tool_is_incomplete(bench: Bench, subject: Subject) -> None:
    bench.install(subject)
    code, record = bench.run(bench.manifest(subject))
    module = only(record)
    assert module.status is ModuleStatus.INCOMPLETE and "required tool not found" in (
        module.reason or ""
    )
    assert (code, record.status) == (2, RunStatus.INCOMPLETE)


@each
def test_a_tool_that_scanned_nothing_is_not_a_pass(bench: Bench, subject: Subject) -> None:
    bench.install(subject)
    bench.tool(subject, files=0)
    code, record = bench.run(bench.manifest(subject))
    assert only(record).status is ModuleStatus.INCOMPLETE
    assert (code, record.status) == (2, RunStatus.INCOMPLETE)


@each
def test_a_crashing_tool_is_an_error_not_a_pass(bench: Bench, subject: Subject) -> None:
    bench.install(subject)
    path = bench.bin / subject.tool
    path.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(7)\n")
    path.chmod(0o755)
    code, record = bench.run(bench.manifest(subject))
    assert only(record).status is ModuleStatus.ERROR
    assert (code, record.status) == (2, RunStatus.INCOMPLETE)


@each
def test_hostile_settings_are_a_configuration_error(bench: Bench, subject: Subject) -> None:
    bench.install(subject)
    bench.tool(subject, files=2)
    manifest = bench.manifest(subject, settings={"paths": ["a.py"], "shell": "rm -rf /"})
    result = bench.cli("run", "--manifest", str(manifest), "--repo", str(bench.repo))
    assert result.exit_code == 3 and "unknown setting" in result.output


@each
def test_the_checkout_is_never_modified(bench: Bench, subject: Subject) -> None:
    bench.install(subject)
    bench.tool(subject, files=2, findings=WORSE)
    before = tree(bench.repo)
    bench.run(bench.manifest(subject, mode="audit"))
    assert tree(bench.repo) == before


def test_a_partial_run_keeps_what_completed(bench: Bench) -> None:
    """One plugin's missing tool must not hide another plugin's verified result."""
    for subject in (BUNDLE, INDEPENDENT):
        bench.install(subject)
    bench.tool(BUNDLE, files=2, findings=DEBT)  # synthlint is deliberately absent
    code, record = bench.run(bench.manifest(BUNDLE, INDEPENDENT, mode="audit"))
    by_key = {m.key: m for m in record.modules}
    assert by_key[BUNDLE.alias].status is ModuleStatus.FINDINGS
    assert by_key[INDEPENDENT.alias].status is ModuleStatus.INCOMPLETE
    assert (code, record.status) == (2, RunStatus.INCOMPLETE)
    assert {m.plugin.plugin_id for m in record.modules if m.plugin} == {
        BUNDLE.plugin_id,
        INDEPENDENT.plugin_id,
    }


# ---- offline behavior ----------------------------------------------------------------------


@each
@pytest.mark.skipif(not sandbox_available(), reason="no OS sandbox on this host")
@pytest.mark.security_integration
def test_a_plugin_check_runs_offline(
    bench: Bench, subject: Subject, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The tool tries the loopback. Without the sandbox it connects (the control); with the
    sandbox the connection is refused, so the finding that proves a leak never appears."""
    bench.install(subject)
    manifest = bench.manifest(subject, mode="audit")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        bench.tool(subject, files=2, leak_port=listener.getsockname()[1])
        _, control = bench.run(manifest)
        assert "NET1" in {f.rule_id for f in only(control).findings}, "the probe must work"

        confined = CommandPolicy(frozenset(), search_path=str(bench.bin), sandbox=True)
        monkeypatch.setattr(cli, "default_policy", lambda: confined)
        code, record = bench.run(manifest)
    assert only(record).status is ModuleStatus.PASSED, only(record).reason
    assert (code, record.status) == (0, RunStatus.PASSED)


# ---- aliases -----------------------------------------------------------------------------


@each
def test_an_alias_keeps_the_builtin_key_and_its_off_switch(bench: Bench, subject: Subject) -> None:
    group, name = subject.alias.split(".")
    bench.install(subject)
    bench.tool(subject, files=2)
    manifest = bench.manifest(subject)
    data = yaml.safe_load(manifest.read_text())
    data["checks"] = {group: {name: {"mode": "off"}}}
    manifest.write_text(yaml.safe_dump(data))
    entry = bench.plan(manifest)["modules"][0]
    assert (entry["key"], entry["status"], entry["mode"]) == (subject.alias, "disabled", "off")
    assert bench.run(manifest)[0] == 2, "nothing verified is never a pass"


@each
def test_an_alias_cannot_name_another_engine(bench: Bench, subject: Subject) -> None:
    group, name = subject.alias.split(".")
    bench.install(subject)
    manifest = bench.manifest(subject)
    data = yaml.safe_load(manifest.read_text())
    data["checks"] = {group: {name: {"mode": "audit", "engine": "other"}}}
    manifest.write_text(yaml.safe_dump(data))
    result = bench.cli("plan", "--manifest", str(manifest))
    assert result.exit_code == 3 and "engine" in result.output
