from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import sys
from datetime import date
from functools import partial
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from sarasec.cli import app as cli
from sarasec.cli.app import app
from sarasec.core.adapter import AdapterContext, AdapterResult
from sarasec.core.store import Store
from sarasec.findings.models import (
    Confidence,
    Coverage,
    RawFinding,
    RunRecord,
    Severity,
    Span,
)
from sarasec.policy import evaluate

runner = CliRunner()
BASE = "b" * 40
HEAD = "a" * 40


class Scanner:
    """A ruff stand-in whose findings the test sets."""

    key = "quality.ruff"
    capability_version = "1"
    advisory = False
    findings: tuple[str, ...] = ()
    version = "1.0"
    path = "src/a.py"
    line = 1

    def run(self, ctx: AdapterContext) -> AdapterResult:
        raw = tuple(
            RawFinding(
                rule_id=name,
                category="lint",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                path=self.path,
                message=f"problem {name}",
                span=Span(line_start=self.line),
                context=name,
            )
            for name in self.findings
        )
        return AdapterResult(findings=raw, coverage=Coverage(analyzed=4), tool_version=self.version)


@pytest.fixture
def scan(monkeypatch: pytest.MonkeyPatch) -> type[Scanner]:
    scanner = type(
        "S", (Scanner,), {"findings": (), "version": "1.0", "path": "src/a.py", "line": 1}
    )
    monkeypatch.setattr(cli, "default_adapters", lambda: {"quality.ruff": scanner()})
    return scanner


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "a.py").write_text("x = 1\n")
    return r


@pytest.fixture
def manifest(tmp_path: Path) -> Path:
    data = {
        "schema_version": 1,
        "target": {"id": "t1", "repository": "o/r", "languages": ["python"]},
        "execution": {"default_profile": "only"},
        "profiles": {"only": ["quality.ruff"]},
        "checks": {"quality": {"ruff": {"mode": "gate"}}},
    }
    path = tmp_path / "m.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def invoke(manifest: Path, repo: Path, *extra: str):  # type: ignore[no-untyped-def]
    return runner.invoke(
        app, ["run", "--manifest", str(manifest), "--repo", str(repo), "--json", *extra]
    )


def export(tmp_path: Path, output: str, name: str = "base.json") -> Path:
    path = tmp_path / name
    path.write_text(output, encoding="utf-8")
    return path


@pytest.mark.parametrize("context", ("local", "pull_request", "scheduled", "manual"))
def test_cli_rejects_declared_production_scope_before_dispatch(
    manifest: Path, repo: Path, context: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    data["execution"]["network"] = "allowed"
    data["network_tests"] = {
        "allowed_environments": ["production"],
        "allowed_hosts": ["service.example.invalid"],
    }
    manifest.write_text(yaml.safe_dump(data), encoding="utf-8")

    def no_dispatch(*args: object, **kwargs: object) -> None:
        pytest.fail("invalid environment reached the runner")

    monkeypatch.setattr(cli, "execute_plan", no_dispatch)
    plan = runner.invoke(app, ["plan", "--manifest", str(manifest), "--context", context, "--json"])
    run = invoke(manifest, repo, "--context", context)
    for result in (plan, run):
        assert result.exit_code == 3, result.output
        assert "network_tests.allowed_environments.0" in result.stderr
        assert "isolated_test" in result.stderr and "staging" in result.stderr
    assert not Store().list_runs()


def test_gate_findings_without_a_baseline_exit_2(scan, manifest: Path, repo: Path) -> None:  # type: ignore[no-untyped-def]
    scan.findings = ("E1",)
    result = invoke(manifest, repo)
    assert result.exit_code == 2
    assert RunRecord.model_validate_json(result.output).status.value == "incomplete"


def test_a_clean_run_exits_0(scan, manifest: Path, repo: Path) -> None:  # type: ignore[no-untyped-def]
    assert invoke(manifest, repo).exit_code == 0


def test_new_findings_against_a_baseline_exit_1_and_existing_debt_exits_0(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    scan.findings = ("E1",)
    base = export(tmp_path, invoke(manifest, repo, "--head", BASE).output)

    same = invoke(manifest, repo, "--baseline", str(base), "--base", BASE, "--head", HEAD)
    assert same.exit_code == 0, same.output

    scan.findings = ("E1", "E2")
    worse = invoke(manifest, repo, "--baseline", str(base), "--base", BASE, "--head", HEAD)
    assert worse.exit_code == 1
    verdict = RunRecord.model_validate_json(worse.output).verdict
    assert verdict and [b.rule_id for b in verdict.blocking] == ["E2"]


def test_repeated_pr_gates_export_the_same_agent_tasks(
    scan: type[Scanner], manifest: Path, repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "evaluate", partial(evaluate, today=date(2026, 1, 1)))
    scan.findings = ("E1",)
    base_result = invoke(manifest, repo, "--head", BASE)
    assert base_result.exit_code == 2, base_result.output
    base = export(tmp_path, base_result.stdout)
    arguments = (
        "--context",
        "pull_request",
        "--baseline",
        str(base),
        "--base",
        BASE,
        "--head",
        HEAD,
    )

    records = []
    briefs = []
    for order in (("E1", "E2", "E3"), ("E3", "E2", "E1")):
        scan.findings = order
        result = invoke(manifest, repo, *arguments)
        assert result.exit_code == 1, result.output
        report = RunRecord.model_validate_json(result.stdout)
        records.append(report)
        exported = runner.invoke(
            app, ["export", "--run-id", report.run_id, "--format", "agent-json"]
        )
        assert exported.exit_code == 0, exported.output
        brief = json.loads(exported.stdout)
        assert brief["run"].pop("run_id") == report.run_id
        briefs.append(brief)

    assert records[0].run_id != records[1].run_id
    assert records[0].report_digest == records[1].report_digest
    assert records[0].verdict == records[1].verdict
    assert briefs[0] == briefs[1]
    assert briefs[0]["verdict"] == {"status": "policy_failed", "exit_code": 1}
    tasks = briefs[0]["fix"]
    assert {task["rule_id"] for task in tasks} == {"E2", "E3"}
    assert all(
        task["relation"] == "new"
        and task["scope"] == {"path": "src/a.py", "line_start": 1}
        and task["expected_invariant"]
        == f"quality.ruff reports no {task['rule_id']} finding for this location"
        for task in tasks
    )


def test_a_stored_run_id_can_be_the_baseline(scan, manifest: Path, repo: Path) -> None:  # type: ignore[no-untyped-def]
    scan.findings = ("E1",)
    first = RunRecord.model_validate_json(invoke(manifest, repo, "--head", BASE).output)
    again = invoke(manifest, repo, "--baseline", first.run_id, "--base", BASE, "--head", HEAD)
    assert again.exit_code == 0, again.output
    assert RunRecord.model_validate_json(again.output).verdict.baseline.source == (  # type: ignore[union-attr]
        f"run {first.run_id}"
    )


def test_agent_brief_rechecks_manifest_based_pr_without_registration(
    scan: type[Scanner], manifest: Path, repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    head = tmp_path / "head"
    repo.rename(head)
    (head / "sarasec.yaml").write_bytes(manifest.read_bytes())

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=CI test", "-c", "user.email=ci@example.test", *args],
            cwd=head,
            encoding="utf-8",
        )

    def commit(message: str) -> str:
        git("add", ".")
        git("-c", "commit.gpgsign=false", "commit", "-qm", message)
        return git("rev-parse", "HEAD").strip()

    git("init", "-q")
    base_sha = commit("base")
    protected = tmp_path / "base" / "sarasec.yaml"
    git("clone", "-q", str(head), str(protected.parent))
    scan.findings = ("E1",)
    baseline = invoke(protected, protected.parent, "--context", "pull_request", "--head", base_sha)
    assert baseline.exit_code == 2, baseline.output
    export(tmp_path, baseline.stdout, "base-report.json")

    source = head / "src" / "a.py"
    source.write_text("x = 1\ny = 2\n", encoding="utf-8")
    head_sha = commit("head")
    export(tmp_path, git("diff", "--no-color", "-U0", "-M", base_sha, head_sha), "changes.diff")
    scan.findings = ("E1", "E2")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    plan = runner.invoke(app, ["plan", "--manifest", str(protected), "--json"])
    assert plan.exit_code == 0 and json.loads(plan.stdout)["context"] == "pull_request"
    blocked = invoke(
        protected,
        head,
        "--baseline",
        "base-report.json",
        "--base",
        base_sha,
        "--head",
        head_sha,
        "--diff",
        "changes.diff",
    )
    assert blocked.exit_code == 1, blocked.output
    previous_run = RunRecord.model_validate_json(blocked.stdout)
    assert previous_run.context == "pull_request"
    result = runner.invoke(
        app, ["export", "--run-id", previous_run.run_id, "--format", "agent-json"]
    )
    assert result.exit_code == 0, result.output
    command = shlex.split(json.loads(result.stdout)["recheck_command"])
    assert command[0] == "sarasec"

    source.write_text("x = 1\ny = 3\n", encoding="utf-8")
    fixed_sha = commit("update")
    export(tmp_path, git("diff", "--no-color", "-U0", "-M", base_sha, fixed_sha), "changes.diff")
    replacements = {"BASE_SHA": base_sha, "HEAD_SHA": fixed_sha}
    scan.findings = ("E1",)
    monkeypatch.delenv("GITHUB_EVENT_NAME")
    assert Store().get_target("t1") is None
    rechecked = runner.invoke(app, [*(replacements.get(arg, arg) for arg in command[1:]), "--json"])
    assert rechecked.exit_code == 0, rechecked.output
    record = RunRecord.model_validate_json(rechecked.stdout)
    assert record.context == "pull_request"
    assert record.profile == previous_run.profile
    assert record.manifest_digest == previous_run.manifest_digest
    assert record.base_sha == base_sha and record.head_sha == fixed_sha
    assert record.verdict and record.verdict.baseline.state == "used"


def test_a_baseline_for_another_revision_is_not_used(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    scan.findings = ("E1",)
    base = export(tmp_path, invoke(manifest, repo, "--head", "c" * 40).output)
    result = invoke(manifest, repo, "--baseline", str(base), "--base", BASE, "--head", HEAD)
    assert result.exit_code == 2
    verdict = RunRecord.model_validate_json(result.output).verdict
    assert verdict and verdict.baseline.state == "unusable"


def test_a_tool_upgrade_between_base_and_head_is_incomplete(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    scan.findings = ("E1",)
    base = export(tmp_path, invoke(manifest, repo, "--head", BASE).output)
    scan.version = "2.0"
    result = invoke(manifest, repo, "--baseline", str(base), "--base", BASE, "--head", HEAD)
    assert result.exit_code == 2
    assert "engine version changed" in result.output


@pytest.mark.parametrize(
    ("old", "new", "rename"),
    [
        ("src/a.py", "src/moved.py", "R100\tsrc/a.py\tsrc/moved.py\n"),
        ("src/café.py", "src/møved.py", 'R100\t"src/caf\\303\\251.py"\t"src/m\\303\\270ved.py"\n'),
    ],
)
def test_a_rename_list_keeps_debt_attached_to_the_moved_file(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path, old: str, new: str, rename: str
) -> None:
    scan.findings = ("E1",)
    scan.path = old
    base = export(tmp_path, invoke(manifest, repo, "--head", BASE).output)
    scan.path = new
    args = ("--baseline", str(base), "--base", BASE, "--head", HEAD)
    assert invoke(manifest, repo, *args).exit_code == 1
    names = export(tmp_path, rename, "renames.txt")
    assert invoke(manifest, repo, *args, "--renames", str(names)).exit_code == 0


@pytest.mark.parametrize("content", ["", "{}", "not json"])
def test_a_corrupt_baseline_stops_the_command_with_exit_3(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path, content: str
) -> None:
    result = invoke(manifest, repo, "--baseline", str(export(tmp_path, content)))
    assert result.exit_code == 3 and "not a sarasec run report" in result.output


def test_an_edited_baseline_stops_the_command_with_exit_3(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    scan.findings = ("E1",)
    text = invoke(manifest, repo, "--head", BASE).output.replace("problem E1", "problem ok")
    result = invoke(manifest, repo, "--baseline", str(export(tmp_path, text)))
    assert result.exit_code == 3 and "report digest" in result.output


def test_an_unknown_baseline_or_rename_file_exits_3(scan, manifest: Path, repo: Path) -> None:  # type: ignore[no-untyped-def]
    assert invoke(manifest, repo, "--baseline", "nope").exit_code == 3
    assert invoke(manifest, repo, "--renames", "missing.txt").exit_code == 3


def test_the_stored_report_carries_the_verdict_and_relations(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    scan.findings = ("E1",)
    base = export(tmp_path, invoke(manifest, repo, "--head", BASE).output)
    run = RunRecord.model_validate_json(
        invoke(manifest, repo, "--baseline", str(base), "--base", BASE, "--head", HEAD).output
    )
    stored = Store().get_run(run.run_id)
    assert stored == run and stored.verdict is not None
    assert [f.baseline_relation.value for f in stored.findings] == ["existing"]


def test_the_human_report_names_what_blocks(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    base = export(tmp_path, invoke(manifest, repo, "--head", BASE).output)
    scan.findings = ("E9",)
    result = runner.invoke(
        app,
        ["run", "--manifest", str(manifest), "--repo", str(repo), "--baseline", str(base)]
        + ["--base", BASE],
    )
    assert result.exit_code == 1
    assert "BLOCKS quality.ruff E9 src/a.py" in result.output


def test_a_baseline_for_another_target_stops_before_any_run_is_recorded(  # type: ignore[no-untyped-def]
    scan, manifest: Path, repo: Path, tmp_path: Path
) -> None:
    foreign = tmp_path / "foreign.yaml"
    data = yaml.safe_load(manifest.read_text())
    data["target"]["id"] = "other"
    foreign.write_text(yaml.safe_dump(data), encoding="utf-8")
    base = export(tmp_path, invoke(foreign, repo, "--head", BASE).output)
    before = len(Store().list_runs())
    result = invoke(manifest, repo, "--baseline", str(base), "--base", BASE)
    assert result.exit_code == 3 and "not o/r / t1" in result.output
    assert len(Store().list_runs()) == before


class TestExportCommand:
    def stored(self, scan, manifest: Path, repo: Path) -> str:  # type: ignore[no-untyped-def]
        scan.findings = ("E1",)
        return RunRecord.model_validate_json(invoke(manifest, repo).output).run_id

    def test_every_format_exports_to_a_file(self, scan, manifest, repo, tmp_path) -> None:  # type: ignore[no-untyped-def]
        run_id = self.stored(scan, manifest, repo)
        for fmt, marker in (
            ("json", '"verdict"'),
            ("markdown", "# SaraSec report"),
            ("sarif", '"version": "2.1.0"'),
            ("agent-json", "sarasec.agent-brief/1"),
            ("summary", "## SaraSec verdict"),
        ):
            out = tmp_path / "reports" / f"out.{fmt}"
            result = runner.invoke(
                app, ["export", "--run-id", run_id, "--format", fmt, "--out", str(out)]
            )
            assert result.exit_code == 0, result.output
            assert marker in out.read_text(encoding="utf-8")

    def test_without_out_it_prints_to_standard_output(self, scan, manifest, repo) -> None:  # type: ignore[no-untyped-def]
        run_id = self.stored(scan, manifest, repo)
        result = runner.invoke(app, ["export", "--run-id", run_id, "--format", "summary"])
        assert result.exit_code == 0 and "## SaraSec verdict" in result.output

    def test_an_existing_file_needs_force(self, scan, manifest, repo, tmp_path) -> None:  # type: ignore[no-untyped-def]
        run_id = self.stored(scan, manifest, repo)
        out = tmp_path / "r.md"
        out.write_text("keep me")
        args = ["export", "--run-id", run_id, "--format", "markdown", "--out", str(out)]
        refused = runner.invoke(app, args)
        assert refused.exit_code == 3 and out.read_text() == "keep me"
        assert runner.invoke(app, [*args, "--force"]).exit_code == 0
        assert out.read_text().startswith("# SaraSec report")

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
    def test_a_symlink_target_is_refused(self, scan, manifest, repo, tmp_path) -> None:  # type: ignore[no-untyped-def]
        run_id = self.stored(scan, manifest, repo)
        victim = tmp_path / "victim.txt"
        victim.write_text("keep me")
        link = tmp_path / "link.md"
        link.symlink_to(victim)
        result = runner.invoke(app, ["export", "--run-id", run_id, "--out", str(link), "--force"])
        assert result.exit_code == 3 and "not a regular file" in result.output
        assert victim.read_text() == "keep me"

    def test_a_directory_target_is_refused(self, scan, manifest, repo, tmp_path) -> None:  # type: ignore[no-untyped-def]
        run_id = self.stored(scan, manifest, repo)
        result = runner.invoke(
            app, ["export", "--run-id", run_id, "--out", str(tmp_path), "--force"]
        )
        assert result.exit_code == 3 and "not a regular file" in result.output

    def test_unknown_runs_exit_3(self, scan) -> None:  # type: ignore[no-untyped-def]
        result = runner.invoke(app, ["export", "--run-id", "nope"])
        assert result.exit_code == 3 and "unknown run" in result.output

    def test_a_run_stored_without_a_verdict_cannot_be_exported(self, scan) -> None:  # type: ignore[no-untyped-def]
        from policy_support import module, record, sealed

        legacy = sealed(record(module())).model_copy(update={"run_id": "legacy"})
        Store().save_run(legacy)
        result = runner.invoke(app, ["export", "--run-id", "legacy", "--format", "markdown"])
        assert result.exit_code == 3 and "no verdict" in result.output
        assert runner.invoke(app, ["export", "--run-id", "legacy"]).exit_code == 0


class TestGithubSummary:
    def enable(self, manifest: Path, mode: str) -> None:
        data = yaml.safe_load(manifest.read_text())
        data["integrations"] = {"github_feedback": {"mode": mode}}
        manifest.write_text(yaml.safe_dump(data), encoding="utf-8")

    def test_the_summary_is_appended_when_the_integration_is_on(  # type: ignore[no-untyped-def]
        self, scan, manifest, repo, tmp_path, monkeypatch
    ) -> None:
        summary = tmp_path / "summary.md"
        summary.write_text("earlier step\n")
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
        self.enable(manifest, "on")
        scan.findings = ("E1",)
        assert invoke(manifest, repo).exit_code == 2
        text = summary.read_text()
        assert text.startswith("earlier step\n") and "**Verdict: incomplete**" in text

    def test_nothing_is_written_when_the_integration_is_off(  # type: ignore[no-untyped-def]
        self, scan, manifest, repo, tmp_path, monkeypatch
    ) -> None:
        summary = tmp_path / "summary.md"
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
        self.enable(manifest, "off")
        assert invoke(manifest, repo).exit_code == 0
        assert not summary.exists()

    def test_nothing_happens_outside_github(self, scan, manifest, repo, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
        self.enable(manifest, "on")
        assert invoke(manifest, repo).exit_code == 0

    @pytest.mark.parametrize(
        ("mode", "repository", "case", "annotations"),
        [
            ("on", "o/r", "head", True),
            ("on", "o/r", "event_head", True),
            ("off", "o/r", "head", False),
            ("on", "other/repo", "head", False),
            ("on", "o/r", "wrong_head", False),
            ("on", "o/r", "wrong_checkout", False),
            ("on", "o/r", "out_of_bounds", False),
            ("on", "o/r", "untracked", False),
            ("on", "o/r", "dirty", False),
            ("on", "o/r", "redacted", False),
        ],
    )
    def test_inline_annotations_keep_json_stdout_and_use_safe_properties(  # type: ignore[no-untyped-def]
        self, scan, manifest, repo, tmp_path, monkeypatch, mode, repository, case, annotations
    ) -> None:
        if shutil.which("git") is None:
            pytest.skip("Git is unavailable")

        def git(*args: str) -> bytes:
            return subprocess.check_output(
                ["git", "-c", "user.name=CI test", "-c", "user.email=ci@example.test", *args],
                cwd=repo,
            )

        version = re.match(rb"git version (\d+)\.(\d+)", git("version"))
        if version is None or (int(version[1]), int(version[2])) < (2, 46):
            pytest.skip("Git 2.46 or newer is required for annotations")
        git("init", "-q")
        scan.path = "src/a,%name.py"
        source = repo / scan.path
        source.write_text("value = 1\n", encoding="utf-8")
        if case == "redacted":
            # The candidate is a regular committed file, but the raw name did not survive.
            scan.path = "src/alice@example.com.py"
            (repo / "src/[REDACTED]").write_text("value = 1\n", encoding="utf-8")
        if case != "untracked":
            git("add", ".")
        git("-c", "commit.gpgsign=false", "commit", "-qm", "test", "--allow-empty")
        revision = git("rev-parse", "HEAD").decode("ascii").strip()
        if case == "dirty":
            source.write_text("value = 2\n", encoding="utf-8")

        self.enable(manifest, mode)
        base = export(tmp_path, invoke(manifest, repo, "--head", BASE).stdout)
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        monkeypatch.setenv("GITHUB_REPOSITORY", repository)
        monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
        if case == "wrong_checkout":
            revision = "0" * 40
        if case == "out_of_bounds":
            scan.line = 100
        monkeypatch.setenv(
            "GITHUB_SHA",
            revision if case in {"head", "wrong_checkout", "out_of_bounds"} else "f" * 40,
        )
        if case in {"event_head", "untracked", "dirty", "redacted"}:
            event = tmp_path / "event.json"
            event.write_text(
                json.dumps(
                    {
                        "repository": {"full_name": "o/r"},
                        "pull_request": {"head": {"sha": revision}},
                    }
                ),
                encoding="utf-8",
            )
            monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
            monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
        scan.findings = ("E1",)
        result = invoke(manifest, repo, "--baseline", str(base), "--base", BASE, "--head", revision)
        assert result.exit_code == 1, result.output
        record = RunRecord.model_validate_json(result.stdout)
        assert record.verdict and len(record.verdict.blocking) == 1
        if annotations:
            assert result.stderr.startswith("::error file=src/a%2C%25name.py,repo=o/r,line=1,")
            assert "problem E1" not in result.stderr
        else:
            assert "::error" not in result.stderr

    def test_a_failing_summary_never_changes_the_exit_code(  # type: ignore[no-untyped-def]
        self, scan, manifest, repo, tmp_path, monkeypatch
    ) -> None:
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "missing-dir" / "summary.md"))
        self.enable(manifest, "on")
        scan.findings = ("E1",)
        result = runner.invoke(
            app, ["run", "--manifest", str(manifest), "--repo", str(repo), "--head", HEAD]
        )
        assert result.exit_code == 2 and "could not write the GitHub job summary" in result.output


class TestLineDiff:
    def base(self, scan, manifest, repo, tmp_path) -> Path:  # type: ignore[no-untyped-def]
        scan.findings = ("E1",)
        return export(tmp_path, invoke(manifest, repo, "--head", BASE).output)

    def args(self, base: Path, *extra: str) -> tuple[str, ...]:
        return ("--baseline", str(base), "--base", BASE, "--head", HEAD, *extra)

    def test_an_occurrence_that_moved_onto_a_changed_line_blocks_only_with_the_diff(  # type: ignore[no-untyped-def]
        self, scan, manifest, repo, tmp_path
    ) -> None:
        base = self.base(scan, manifest, repo, tmp_path)
        scan.line = 40
        assert invoke(manifest, repo, *self.args(base)).exit_code == 0
        touched = export(
            tmp_path,
            "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n"
            "@@ -1 +1 @@\n-old\n+new\n",
            "changes.diff",
        )
        result = invoke(manifest, repo, *self.args(base, "--diff", str(touched)))
        assert result.exit_code == 1
        assert "not on an unchanged baseline line" in result.output

    def test_an_unchanged_line_that_only_moved_down_stays_existing(  # type: ignore[no-untyped-def]
        self, scan, manifest, repo, tmp_path
    ) -> None:
        base = self.base(scan, manifest, repo, tmp_path)
        scan.line = 4
        shifted = export(
            tmp_path,
            "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n"
            "@@ -0,0 +1,3 @@\n+a\n+b\n+c\n",
            "changes.diff",
        )
        assert invoke(manifest, repo, *self.args(base, "--diff", str(shifted))).exit_code == 0

    def test_renames_come_from_the_diff_too(self, scan, manifest, repo, tmp_path) -> None:  # type: ignore[no-untyped-def]
        base = self.base(scan, manifest, repo, tmp_path)
        scan.path = "src/moved.py"
        assert invoke(manifest, repo, *self.args(base)).exit_code == 1
        renamed = export(
            tmp_path,
            "diff --git a/src/a.py b/src/moved.py\nsimilarity index 100%\n"
            "rename from src/a.py\nrename to src/moved.py\n",
            "changes.diff",
        )
        assert invoke(manifest, repo, *self.args(base, "--diff", str(renamed))).exit_code == 0

    def test_an_unrelated_quoted_path_does_not_disable_line_matching(  # type: ignore[no-untyped-def]
        self, scan, manifest, repo, tmp_path
    ) -> None:
        base = self.base(scan, manifest, repo, tmp_path)
        scan.line = 40
        text = (
            'diff --git "a/caf\\303\\251.py" "b/caf\\303\\251.py"\n'
            '--- "a/caf\\303\\251.py"\n+++ "b/caf\\303\\251.py"\n@@ -1 +1 @@\n-old\n+new\n'
            "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n"
            "@@ -1 +1 @@\n-old\n+new\n"
        )
        diff = export(tmp_path, text, "changes.diff")
        result = invoke(manifest, repo, *self.args(base, "--diff", str(diff)))
        assert result.exit_code == 1
        assert "not on an unchanged baseline line" in result.output

    def test_a_diff_that_cannot_be_read_reliably_exits_3(  # type: ignore[no-untyped-def]
        self, scan, manifest, repo, tmp_path
    ) -> None:
        base = self.base(scan, manifest, repo, tmp_path)
        diff = export(tmp_path, '--- "a/bad\\qescape.py"\n+++ b/ok.py\n', "changes.diff")
        result = invoke(manifest, repo, *self.args(base, "--diff", str(diff)))
        assert result.exit_code == 3
        assert "could not be read reliably" in result.output

    def test_a_missing_diff_file_exits_3(self, scan, manifest, repo) -> None:  # type: ignore[no-untyped-def]
        assert invoke(manifest, repo, "--diff", "missing.diff").exit_code == 3


def test_coverage_scope_exports_changed_head_ranges(tmp_path: Path) -> None:
    diff = tmp_path / "source.diff"
    diff.write_text(
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
        "@@ -2 +2,2 @@\n-old\n+first\n+second\n"
        "@@ -4 +4,0 @@\n-removed\n"
        'diff --git "a/\\303\\244.py" "b/\\303\\244.py"\nnew file mode 100644\n'
        '--- /dev/null\n+++ "b/\\303\\244.py"\n@@ -0,0 +1 @@\n+new\n',
        encoding="utf-8",
    )
    result = runner.invoke(app, ["coverage", "scope", "--diff", str(diff)])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output) == {
        "schema_version": 1,
        "files": {"a.py": [[2, 3]], "ä.py": [[1, 1]]},
    }
    bound = runner.invoke(app, ["coverage", "scope", "--diff", str(diff), "--head", HEAD])
    assert bound.exit_code == 0, bound.output
    assert json.loads(bound.output) == {**json.loads(result.output), "revision": HEAD}
    invalid = runner.invoke(app, ["coverage", "scope", "--diff", str(diff), "--head", "HEAD"])
    assert invalid.exit_code == 3


@pytest.mark.parametrize(
    "text",
    [
        "unrecognized text",
        "diff --git a/a.py b/a.py\nindex 1111111..2222222 100644\n",
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/other.py\n@@ -1 +1 @@\n-old\n+new",
        'diff --git "a/a\\\\b.py" "b/a\\\\b.py"\n--- "a/a\\\\b.py"\n+++ "b/a\\\\b.py"\n'
        "@@ -1 +1 @@\n-old\n+new",
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old",
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,2 @@\n same\n-a\n+b",
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +9 @@\n-old\n+new",
    ],
)
def test_coverage_scope_rejects_unreliable_diff(text: str, tmp_path: Path) -> None:
    diff = tmp_path / "source.diff"
    diff.write_text(text, encoding="utf-8")
    result = runner.invoke(app, ["coverage", "scope", "--diff", str(diff)])
    assert result.exit_code == 3, result.output
    assert "diff is invalid" in result.output
