"""Select a CI lane from the tested merge tree and check its job conclusions."""

import json
import os
import subprocess
import sys
from pathlib import Path

TUI_PATHS = {
    "examples/demo_tui_findings.py",
    "tests/test_tui.py",
    "tests/test_tui_compare.py",
    "tests/test_tui_findings.py",
    "tests/test_tui_plan.py",
    "tests/test_tui_plugins.py",
    "tests/test_tui_run.py",
}
DOC_PATHS = {"CONTRIBUTING.md", "README.md", "specifications/external/frontend.md"}
LANE_JOBS = {
    "full": {
        "checks-linux-312",
        "checks-linux-314",
        "checks-windows-312",
        "checks-windows-314",
        "security-scanners",
    },
    "tui": {"tui-static", "tui-tests-linux", "tui-tests-windows"},
    "docs": {"docs"},
}


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args])


def merge_diff(event: Path, commit: str) -> tuple[str, list[tuple[str, str]]]:
    pr = json.loads(event.read_bytes())["pull_request"]
    base, head = pr["base"]["sha"], pr["head"]["sha"]
    parents = git("show", "-s", "--format=%H %P", "HEAD").decode("ascii").split()
    if parents != [commit, base, head]:
        raise ValueError("the checked-out merge and its parents do not match the PR event")

    raw = git("diff", "--name-status", "--no-renames", "--no-ext-diff", "-z", base, commit, "--")
    if not raw or not raw.endswith(b"\0"):
        raise ValueError("no complete changed-file list")
    fields = raw[:-1].decode("utf-8").split("\0")
    changes = list(zip(fields[::2], fields[1::2], strict=True))
    if any(status not in {"A", "D", "M", "T"} or not path for status, path in changes):
        raise ValueError("invalid changed-file status or path")
    return base, changes


def classify_paths(paths: list[str]) -> str:
    lane = "docs"
    for path in paths:
        if path in TUI_PATHS or (path.startswith("src/sarasec/tui/") and path.endswith(".py")):
            lane = "tui"
        elif (
            path in DOC_PATHS
            or (path.startswith("docs/") and path.endswith(".md"))
            or (path.startswith("docs/assets/screenshots/") and path.endswith((".png", ".svg")))
        ):
            continue
        else:
            return "full"
    return lane if paths else "full"


def select_lane() -> tuple[str, str]:
    if os.environ["GITHUB_EVENT_NAME"] != "pull_request":
        return "full", "full suite for push and manual runs"
    targeted = (
        os.environ["TARGETED_PILOT"] == "true" or os.environ.get("TARGETED_DEFAULT") == "true"
    )
    if not targeted or os.environ["FORCE_FULL"] == "true":
        return "full", "full suite by default or by request"
    try:
        _, changes = merge_diff(Path(os.environ["GITHUB_EVENT_PATH"]), os.environ["GITHUB_SHA"])
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
        return "full", "could not verify all changed paths"
    if any(status in {"D", "T"} for status, _ in changes):
        return "full", "file removals or type changes require the full suite"
    lane = classify_paths([path for _, path in changes])
    reason = {
        "full": "changed paths require the full suite",
        "tui": "only TUI and approved documentation paths changed",
        "docs": "only approved documentation paths changed",
    }
    return lane, reason[lane]


def verify_required(needs: dict[str, dict[str, str]], lane: str) -> list[str]:
    if lane not in LANE_JOBS:
        return [f"Unknown CI lane: {lane!r}"]
    expected = LANE_JOBS[lane] | {"classify"}
    jobs = set().union(*LANE_JOBS.values(), {"classify"})
    errors = []
    for job in sorted(jobs):
        result = needs.get(job, {}).get("result")
        wanted = "success" if job in expected else "skipped"
        if result != wanted:
            errors.append(f"{job}: expected {wanted}, got {result!r}")
    return errors


def check_docs(event: Path, commit: str) -> int:
    base, _ = merge_diff(event, commit)
    readme = Path("README.md")
    try:
        if readme.is_symlink() or not readme.is_file():
            raise ValueError("expected a regular file")
        readme.read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"Invalid packaging README: {exc}", file=sys.stderr)
        return 1
    # Markdown uses trailing spaces for hard line breaks.
    return subprocess.run(
        ["git", "-c", "core.whitespace=-blank-at-eol", "diff", "--check", base, commit, "--"],
        check=False,
    ).returncode


def main() -> int:
    match sys.argv[1:]:
        case ["classify"]:
            lane, reason = select_lane()
            print(f"CI lane: {lane}. {reason}.")
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
                output.write(f"lane={lane}\n")
            with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
                summary.write(f"CI lane: **{lane}**. {reason}.\n")
            return 0
        case ["docs"]:
            return check_docs(Path(os.environ["GITHUB_EVENT_PATH"]), os.environ["GITHUB_SHA"])
        case ["required"]:
            errors = verify_required(json.loads(os.environ["CI_NEEDS"]), os.environ["CI_LANE"])
            for error in errors:
                print(error, file=sys.stderr)
            return int(bool(errors))
        case _:
            sys.exit("Usage: ci_lanes.py {classify|docs|required}")


if __name__ == "__main__":
    sys.exit(main())
