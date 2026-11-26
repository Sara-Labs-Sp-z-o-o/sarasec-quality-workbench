import json
import os
import runpy
import subprocess
from pathlib import Path

import pytest

LANES = runpy.run_path(str(Path(__file__).resolve().parents[2] / ".github/scripts/ci_lanes.py"))


@pytest.mark.parametrize(
    ("paths", "lane"),
    [
        (["README.md", "docs/WINDOWS_SCANS.md", "docs/assets/screenshots/dashboard.png"], "docs"),
        (["src/sarasec/tui/app.py", "tests/test_tui_run.py", "docs/TUI_DESIGN.md"], "tui"),
        (["examples/demo_tui_findings.py"], "tui"),
        (["specifications/external/frontend.md"], "docs"),
        (["src/sarasec/tui/app.py", "src/sarasec/core/executor.py"], "full"),
        (["src/sarasec/bundle/security/_bundle.py"], "full"),
        (["tests/conftest.py", "README.md"], "full"),
        (["tests/test_tui_new.py"], "full"),
        ([".github/workflows/ci.yml"], "full"),
        (["uv.lock"], "full"),
        (["docs/scripts/build.py"], "full"),
        (["unexpected path\nREADME.md"], "full"),
        ([], "full"),
    ],
)
def test_lane_allowlist(paths: list[str], lane: str) -> None:
    assert LANES["classify_paths"](paths) == lane


@pytest.fixture
def merge_event(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    def git(*args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-b", "base")
    git("config", "user.name", "CI test")
    git("config", "user.email", "ci@example.test")
    git("config", "commit.gpgsign", "false")
    git("config", "core.autocrlf", "false")
    (tmp_path / "shared.py").write_text("# shared\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "base")
    base = git("rev-parse", "HEAD")

    git("switch", "-c", "topic")
    git("mv", "shared.py", "README.md")
    git("commit", "-m", "move shared file to docs")
    head = git("rev-parse", "HEAD")
    git("switch", "base")
    git("merge", "--no-ff", "topic")

    event = tmp_path / "event.json"
    event.write_text(
        json.dumps({"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_SHA", git("rev-parse", "HEAD"))
    monkeypatch.setenv("TARGETED_PILOT", "true")
    monkeypatch.setenv("FORCE_FULL", "false")
    return event


def test_move_into_docs_preserves_the_old_path(merge_event: Path) -> None:
    _, paths = LANES["merge_diff"](merge_event, os.environ["GITHUB_SHA"])
    assert set(paths) == {"shared.py", "README.md"}
    assert LANES["select_lane"]() == ("full", "changed paths require the full suite")


@pytest.mark.parametrize("condition", ["event missing", "stale checkout", "git failure"])
def test_unavailable_diff_selects_full(
    condition: str, merge_event: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if condition == "event missing":
        merge_event.unlink()
    elif condition == "stale checkout":
        monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    else:
        monkeypatch.chdir(merge_event.parent.parent)
    assert LANES["select_lane"]() == ("full", "could not verify all changed paths")


@pytest.mark.parametrize(
    ("event", "pilot", "forced"),
    [
        ("pull_request", "false", "false"),
        ("pull_request", "true", "true"),
        ("push", "true", "false"),
        ("workflow_dispatch", "true", "false"),
    ],
)
def test_full_suite_defaults_and_overrides(
    event: str, pilot: str, forced: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    monkeypatch.setenv("TARGETED_PILOT", pilot)
    monkeypatch.setenv("FORCE_FULL", forced)
    assert LANES["select_lane"]()[0] == "full"


def results(*ran: str) -> dict[str, dict[str, str]]:
    return {
        job: {"result": "success" if job in ran else "skipped"}
        for job in ("classify", "checks", "security-scanners", "tui-static", "tui-tests", "docs")
    }


@pytest.mark.parametrize(
    ("lane", "ran"),
    [
        ("full", ("checks", "security-scanners")),
        ("tui", ("tui-static", "tui-tests")),
        ("docs", ("docs",)),
    ],
)
def test_required_accepts_only_selected_jobs(lane: str, ran: tuple[str, ...]) -> None:
    assert LANES["verify_required"](results("classify", *ran), lane) == []


@pytest.mark.parametrize("outcome", ["failure", "cancelled", "skipped", "missing"])
def test_required_rejects_incomplete_jobs(outcome: str) -> None:
    needs = results("classify", "tui-static", "tui-tests")
    if outcome == "missing":
        del needs["tui-tests"]
    else:
        needs["tui-tests"]["result"] = outcome
    assert LANES["verify_required"](needs, "tui") == [
        f"tui-tests: expected success, got {None if outcome == 'missing' else outcome!r}"
    ]


def test_required_rejects_an_unexpected_job_or_unknown_lane() -> None:
    needs = results("classify", "docs", "tui-tests")
    assert LANES["verify_required"](needs, "docs") == ["tui-tests: expected skipped, got 'success'"]
    assert LANES["verify_required"](needs, "") == ["Unknown CI lane: ''"]
