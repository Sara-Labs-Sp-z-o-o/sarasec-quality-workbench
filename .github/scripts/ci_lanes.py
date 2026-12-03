"""Select a CI lane from the tested merge tree and check its job conclusions."""

import json
import os
import re
import subprocess
import sys
import zlib
from pathlib import Path
from typing import NamedTuple
from urllib.parse import unquote, urlsplit

TUI_PATHS = {
    "README.md",
    "examples/demo_tui_findings.py",
    "tests/test_tui.py",
    "tests/test_tui_compare.py",
    "tests/test_tui_findings.py",
    "tests/test_tui_plan.py",
    "tests/test_tui_plugins.py",
    "tests/test_tui_run.py",
}
DOC_PATHS = {
    "CONTRIBUTING.md",
    "specifications/external/backend.md",
    "specifications/external/frontend.md",
}
REGULAR_MODES = {"100644", "100755"}
RAW_CHANGE = re.compile(r":([0-7]{6}) ([0-7]{6}) [0-9a-f]+ [0-9a-f]+ ([ADMT])")
GALLERY = Path("docs/assets/screenshots")
CORE_SCREENSHOTS = {
    "01-targets.png",
    "02-modules.png",
    "03-run.png",
    "04-findings.png",
    "05-finding-detail.png",
}
SCREENSHOT_LINK = re.compile(
    r"!\[[^\]\n]*\]\(\s*(?:"
    r"<((?:\./)?docs/assets/screenshots/[^>\n]+)>"
    r"|((?:\./)?docs/assets/screenshots/[^>\s)]+))"
    r"""(?:[ \t]+(?:"[^"\n]*"|'[^'\n]*'))?[ \t]*\)"""
)
README_LINK = re.compile(
    r"(?<!\\)\[[^\]\n]+\]\(\s*(?:<([^>\n]+)>|([^<>\s()]+))"
    r"(?:[ \t]+(?:\"[^\"\n]*\"|'[^'\n]*'))?\s*\)"
)
INLINE_CODE = re.compile(r"(`+)(?!`)[^\n]*?(?<!`)\1(?!`)")
HTML_COMMENT = re.compile(r"<!--.*?(?:-->|$)", re.S)
MARKDOWN_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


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


class ChangedFile(NamedTuple):
    path: str
    status: str
    old_mode: str
    new_mode: str

    @property
    def requires_full(self) -> bool:
        return (
            self.status not in {"A", "M"}
            or self.new_mode not in REGULAR_MODES
            or self.old_mode != ("000000" if self.status == "A" else self.new_mode)
        )


def merge_diff(event: Path, commit: str) -> tuple[str, list[ChangedFile]]:
    pr = json.loads(event.read_bytes())["pull_request"]
    base, head = pr["base"]["sha"], pr["head"]["sha"]
    parents = git("show", "-s", "--format=%H %P", "HEAD").decode("ascii").split()
    if parents != [commit, base, head]:
        raise ValueError("the checked-out merge and its parents do not match the PR event")

    raw = git("diff", "--raw", "--no-renames", "--no-ext-diff", "-z", base, commit, "--")
    if not raw or not raw.endswith(b"\0"):
        raise ValueError("no complete changed-file list")
    fields = raw[:-1].decode("utf-8").split("\0")
    changes = []
    for metadata, path in zip(fields[::2], fields[1::2], strict=True):
        match = RAW_CHANGE.fullmatch(metadata)
        if match is None or not path or not path.isprintable():
            raise ValueError("invalid changed-file metadata or path")
        changes.append(ChangedFile(path, match[3], match[1], match[2]))
    return base, changes


def classify_paths(paths: list[str]) -> str:
    lane = "docs"
    for path in paths:
        if (
            path in TUI_PATHS
            or (path.startswith("src/sarasec/tui/") and path.endswith(".py"))
            or (path.startswith("docs/assets/screenshots/") and path.endswith((".png", ".svg")))
        ):
            lane = "tui"
        elif path in DOC_PATHS or (path.startswith("docs/") and path.endswith(".md")):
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
    if any(change.requires_full for change in changes):
        return "full", "file removals, type changes or nonregular files require the full suite"
    lane = classify_paths([change.path for change in changes])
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


def _readme_prose(text: str) -> str:
    lines: list[str] = []
    opened = ""
    for line in HTML_COMMENT.sub("", text).splitlines():
        fence = MARKDOWN_FENCE.match(line)
        if opened:
            if fence is not None and fence[1].startswith(opened) and not fence[2].strip():
                opened = ""
        elif fence is not None:
            opened = fence[1]
        elif not line.startswith(("    ", "\t")):
            lines.append(line)
    return "\n".join(lines)


def readme_link_errors(root: Path) -> list[str]:
    """Check local file destinations in the README and documentation index."""
    errors: list[str] = []
    root = root.resolve()
    for relative in (Path("README.md"), Path("docs/README.md")):
        readme = root / relative
        try:
            if readme.is_symlink() or not readme.resolve().is_relative_to(root):
                raise ValueError("README must be a regular file in the checkout")
            prose = INLINE_CODE.sub("code", _readme_prose(readme.read_text(encoding="utf-8")))
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(f"Cannot check links in {relative.as_posix()}: {exc}")
            continue
        for angled, plain in README_LINK.findall(prose):
            destination = angled or plain
            try:
                url = urlsplit(destination)
                if url.scheme or url.netloc or not url.path:
                    continue
                path = unquote(url.path)
                absolute = (
                    (root / path.lstrip("/")) if path.startswith("/") else readme.parent / path
                )
                target = absolute.resolve()
                if not target.is_relative_to(root) or not target.exists():
                    raise ValueError("missing path in the checkout")
            except (OSError, ValueError, RuntimeError) as exc:
                errors.append(
                    f"Invalid local link in {relative.as_posix()}: {destination!r} ({exc})"
                )
    return errors


def _valid_png(path: Path) -> bool:
    with path.open("rb") as source:
        size = os.fstat(source.fileno()).st_size
        if source.read(8) != PNG_SIGNATURE:
            return False
        has_header = has_data = False
        while len(header := source.read(8)) == 8:
            count = int.from_bytes(header[:4], "big")
            kind = header[4:]
            if count > size - source.tell() - 4:
                return False
            if not has_header:
                if kind != b"IHDR" or count != 13:
                    return False
                has_header = True
            checksum = zlib.crc32(kind)
            remaining = count
            while remaining:
                block = source.read(min(remaining, 65536))
                if not block:
                    return False
                checksum = zlib.crc32(block, checksum)
                remaining -= len(block)
            if source.read(4) != checksum.to_bytes(4, "big"):
                return False
            if kind == b"IDAT" and count:
                has_data = True
            if kind == b"IEND":
                return count == 0 and has_data and source.read(1) == b""
    return False


def screenshot_errors(root: Path) -> list[str]:
    readme = root / "README.md"
    try:
        if readme.is_symlink() or not readme.is_file():
            raise ValueError("expected a regular README.md")
        text = readme.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return ["The screenshot gallery requires a readable README.md"]
    linked = {
        Path(angled or plain) for angled, plain in SCREENSHOT_LINK.findall(_readme_prose(text))
    }
    expected = {GALLERY / name for name in CORE_SCREENSHOTS}
    errors = [
        f"README is missing an image reference for {path.as_posix()}"
        for path in sorted(expected - linked)
    ]
    if any((root / parent).is_symlink() for parent in (GALLERY, *GALLERY.parents)):
        return [*errors, "Screenshot directory must be inside the checkout"]
    for path in sorted(expected | linked):
        file = root / path
        if path.parent != GALLERY or path.suffix not in {".png", ".svg"}:
            errors.append(f"Invalid screenshot reference: {path.as_posix()}")
            continue
        if file.is_symlink() or not file.is_file():
            errors.append(f"Missing regular screenshot file: {path.as_posix()}")
            continue
        if path.suffix == ".png":
            try:
                valid = _valid_png(file)
            except OSError:
                valid = False
            if not valid:
                errors.append(f"Invalid PNG screenshot: {path.as_posix()}")
    return errors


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
        case ["screenshots" | "readme-links" as check]:
            errors = (screenshot_errors if check == "screenshots" else readme_link_errors)(
                Path.cwd()
            )
            for error in errors:
                print(error, file=sys.stderr)
            return int(bool(errors))
        case ["required"]:
            errors = verify_required(json.loads(os.environ["CI_NEEDS"]), os.environ["CI_LANE"])
            for error in errors:
                print(error, file=sys.stderr)
            return int(bool(errors))
        case _:
            sys.exit("Usage: ci_lanes.py {classify|docs|screenshots|readme-links|required}")


if __name__ == "__main__":
    sys.exit(main())
