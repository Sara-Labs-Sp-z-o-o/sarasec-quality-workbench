import json
import os
import re
import runpy
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
LANES = runpy.run_path(str(REPO / ".github/scripts/ci_lanes.py"))
README_LINKS = runpy.run_path(str(REPO / ".github/scripts/readme_links.py"))


@pytest.mark.parametrize(
    ("paths", "lane"),
    [
        (["CONTRIBUTING.md", "docs/WINDOWS_SCANS.md"], "docs"),
        (["README.md"], "tui"),
        (["docs/assets/screenshots/dashboard.png"], "tui"),
        (["src/sarasec/tui/app.py", "tests/test_tui_run.py", "docs/TUI_DESIGN.md"], "tui"),
        (["examples/demo_tui_findings.py"], "tui"),
        (["specifications/external/frontend.md"], "docs"),
        (["specifications/external/backend.md"], "docs"),
        (["specifications/external/backend.md", "src/sarasec/core/runner.py"], "full"),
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


def test_tui_static_preserves_the_docs_diff_check() -> None:
    jobs = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    docs = jobs["docs"]["steps"]
    tui = jobs["tui-static"]["steps"]
    command = "python3 .github/scripts/ci_lanes.py docs"
    assert any(step.get("run") == command for step in docs)
    assert any(step.get("run") == command for step in tui)
    assert tui[0]["with"]["fetch-depth"] == 2


def test_ci_external_actions_are_pinned_to_full_commits() -> None:
    workflow = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    actions = {
        step["uses"]
        for job in workflow["jobs"].values()
        for step in job.get("steps", [])
        if "uses" in step and not step["uses"].startswith("./")
    }
    assert actions
    assert (
        sorted(action for action in actions if not re.fullmatch(r"[^@]+@[0-9a-f]{40}", action))
        == []
    )


def test_readme_screenshot_gallery_is_complete() -> None:
    assert not LANES["screenshot_errors"](REPO)


def test_readme_local_links_exist() -> None:
    assert not README_LINKS["readme_link_errors"](REPO)


def test_readme_link_check_ignores_external_links_and_examples(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "guide here.md").write_text("# Guide\n", encoding="utf-8")
    (docs / "README.md").write_text("[Home](../README.md)\n", encoding="utf-8")
    (tmp_path / "README.md").write_text(
        "\n".join(
            (
                "[Guide](<docs/guide here.md#guide>)",
                '[Root](/docs/guide%20here.md "Guide")',
                "[External](https://example.test/absent)",
                "[Section](#anchor)",
                "`[Inline example](file.md)`",
                "<!-- [Hidden](file.md) -->",
                "```markdown\n[Example](file.md)\n```",
                "> ```markdown\n> [Example](file.md)\n> ```",
                "Example: `first line\n[Example](file.md)`",
                "[`Missing`](docs/missing.md)",
                "[Outside](../outside.md)",
                "[[Guide]](docs/guide(v2).md)",
                "[Reference][missing]",
                "",
                "[missing]: docs/unavailable.md",
            )
        ),
        encoding="utf-8",
    )
    errors = README_LINKS["readme_link_errors"](tmp_path)
    assert len(errors) == 4
    for path in ("docs/missing.md", "../outside.md", "docs/guide(v2).md", "docs/unavailable.md"):
        assert any(path in error for error in errors)


def test_screenshot_check_catches_absent_markdown_and_invalid_file(tmp_path: Path) -> None:
    gallery = tmp_path / LANES["GALLERY"]
    gallery.mkdir(parents=True)
    names = sorted(LANES["CORE_SCREENSHOTS"])
    for name in names:
        (gallery / name).write_bytes((REPO / LANES["GALLERY"] / name).read_bytes())
    (gallery / names[-1]).write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    commented = f"<!-- ![Demo](docs/assets/screenshots/{names[0]}) -->"
    truncated = f"![Demo](docs/assets/screenshots/{names[1]}"
    fenced = f"`````markdown\n![Demo](docs/assets/screenshots/{names[2]})\n``````"
    (tmp_path / "README.md").write_text(
        "\n".join(
            [
                commented,
                truncated,
                fenced,
                f"![Present](docs/assets/screenshots/{names[3]})",
                "![Broken](./docs/assets/screenshots/missing.png)",
            ]
        ),
        encoding="utf-8",
    )
    errors = LANES["screenshot_errors"](tmp_path)
    for name in (*names[:3], names[-1]):
        assert any("missing an image reference" in error and name in error for error in errors)
    assert any("Invalid PNG" in error and names[-1] in error for error in errors)
    assert any("Missing regular screenshot" in error and "missing.png" in error for error in errors)
    assert not any(names[3] in error for error in errors)


@pytest.fixture
def merge_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> Path:
    def git(*args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=tmp_path, text=True).strip()

    git("init", "-b", "base")
    git("config", "user.name", "CI test")
    git("config", "user.email", "ci@example.test")
    git("config", "commit.gpgsign", "false")
    git("config", "core.autocrlf", "false")
    old_path = getattr(request, "param", "shared.py")
    (tmp_path / old_path).write_text("# shared\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "base")
    base = git("rev-parse", "HEAD")

    git("switch", "-c", "topic")
    if old_path == "README.md":
        (tmp_path / "README.md").write_text("# Updated\n", encoding="utf-8")
        git("add", "README.md")
    else:
        git("mv", old_path, "README.md")
    git("commit", "-m", "change topic file")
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
    monkeypatch.delenv("TARGETED_DEFAULT", raising=False)
    monkeypatch.setenv("FORCE_FULL", "false")
    return event


@pytest.mark.parametrize("merge_event", ["shared.py", "CONTRIBUTING.md"], indirect=True)
def test_move_requires_full_even_between_approved_paths(merge_event: Path) -> None:
    _, changes = LANES["merge_diff"](merge_event, os.environ["GITHUB_SHA"])
    assert ("A", "README.md") in [(change.status, change.path) for change in changes]
    assert len(changes) == 2 and any(change.status == "D" for change in changes)
    assert LANES["select_lane"]() == (
        "full",
        "file removals, type changes or nonregular files require the full suite",
    )


@pytest.mark.parametrize("merge_event", ["README.md"], indirect=True)
def test_repository_default_can_enable_targeted_selection(
    merge_event: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TARGETED_PILOT", "false")
    assert LANES["select_lane"]()[0] == "full"
    monkeypatch.setenv("TARGETED_DEFAULT", "true")
    assert LANES["select_lane"]()[0] == "tui"
    monkeypatch.setenv("FORCE_FULL", "true")
    assert LANES["select_lane"]()[0] == "full"


@pytest.mark.parametrize(
    ("old_mode", "new_mode", "status"),
    [
        ("000000", "120000", "A"),
        ("000000", "160000", "A"),
        ("120000", "120000", "M"),
        ("160000", "160000", "M"),
        ("100644", "100755", "M"),
        ("100755", "100644", "M"),
    ],
)
def test_nonregular_entries_and_mode_changes_require_the_full_suite(
    old_mode: str, new_mode: str, status: str, merge_event: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_git: Callable[..., bytes] = LANES["git"]

    def git(*args: str) -> bytes:
        if args[0] == "diff":
            return f":{old_mode} {new_mode} 0000000 1111111 {status}\0docs/guide.md\0".encode()
        return original_git(*args)

    monkeypatch.setitem(LANES["merge_diff"].__globals__, "git", git)
    assert LANES["select_lane"]()[0] == "full"


@pytest.mark.parametrize("readme", [None, b"\xff", b"# Workbench\n"])
def test_docs_requires_a_readable_packaging_readme(merge_event: Path, readme: bytes | None) -> None:
    path = merge_event.parent / "README.md"
    if readme is None:
        path.unlink()
    else:
        path.write_bytes(readme)
    assert LANES["check_docs"](merge_event, os.environ["GITHUB_SHA"]) == int(
        readme != b"# Workbench\n"
    )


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
    monkeypatch.setenv("TARGETED_DEFAULT", "false" if event == "pull_request" else "true")
    monkeypatch.setenv("FORCE_FULL", forced)
    assert LANES["select_lane"]()[0] == "full"


FULL = (
    "checks-linux-312",
    "checks-linux-314",
    "checks-windows-312",
    "checks-windows-314",
    "security-scanners",
)
TUI = ("tui-static", "tui-tests-linux", "tui-tests-windows")


def results(*ran: str) -> dict[str, dict[str, str]]:
    return {
        job: {"result": "success" if job in ran else "skipped"}
        for job in ("classify", *FULL, *TUI, "docs")
    }


@pytest.mark.parametrize(
    ("lane", "ran"),
    [
        ("full", FULL),
        ("tui", TUI),
        ("docs", ("docs",)),
    ],
)
def test_required_accepts_only_selected_jobs(lane: str, ran: tuple[str, ...]) -> None:
    assert LANES["verify_required"](results("classify", *ran), lane) == []


@pytest.mark.parametrize("outcome", ["failure", "cancelled", "skipped", "missing"])
@pytest.mark.parametrize("job", ["tui-tests-linux", "tui-tests-windows"])
def test_required_rejects_incomplete_jobs(outcome: str, job: str) -> None:
    needs = results("classify", *TUI)
    if outcome == "missing":
        del needs[job]
    else:
        needs[job]["result"] = outcome
    assert LANES["verify_required"](needs, "tui") == [
        f"{job}: expected success, got {None if outcome == 'missing' else outcome!r}"
    ]


def test_required_rejects_an_unexpected_job_or_unknown_lane() -> None:
    needs = results("classify", "docs", "tui-tests-linux")
    assert LANES["verify_required"](needs, "docs") == [
        "tui-tests-linux: expected skipped, got 'success'"
    ]
    assert LANES["verify_required"](needs, "") == ["Unknown CI lane: ''"]
