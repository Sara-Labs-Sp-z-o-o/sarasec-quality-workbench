from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from sarasec.baseline import LineMap, parse_diff


def file_diff(path: str, *hunks: str, old: str | None = None) -> str:
    return "\n".join(
        [
            f"diff --git a/{old or path} b/{path}",
            f"--- a/{old or path}",
            f"+++ b/{path}",
            *hunks,
            "",
        ]
    )


def test_a_replaced_line_is_touched_and_its_neighbours_are_not() -> None:
    lines = parse_diff(file_diff("src/a.py", "@@ -5 +5 @@"))
    assert [lines.base_to_head("src/a.py", n) for n in (4, 5, 6)] == [4, None, 6]


def test_header_like_source_lines_do_not_change_the_hunk_path() -> None:
    text = file_diff(
        "src/a.py",
        "@@ -5 +5 @@",
        "--- removed source text",
        "+++ b/decoy.py",
        "@@ -9 +9 @@",
        "-previous",
        "+next",
    )
    lines = parse_diff(text)
    assert lines.reliable
    assert lines.base_to_head("src/a.py", 5) is None
    assert lines.base_to_head("src/a.py", 9) is None
    assert lines.base_to_head("decoy.py", 9) == 9


def test_header_like_deleted_line_does_not_make_the_map_unreliable() -> None:
    text = "\n".join(
        ["diff --git a/d.py b/d.py", "--- a/d.py", "+++ /dev/null", "@@ -1 +0,0 @@", "--- text"]
    )
    assert parse_diff(text) == LineMap()


def test_cli_preserves_a_bare_carriage_return_inside_diff_content(tmp_path: Path) -> None:
    from sarasec.baseline.load import load_diff

    text = file_diff(
        "src/a.py", "@@ -5 +5 @@", "-old\rbreak", "+++ b/decoy.py", "@@ -9 +9 @@", "-old", "+new"
    )
    path = tmp_path / "source.diff"
    path.write_bytes(text.encode())
    lines = load_diff(path)
    assert lines is not None
    assert lines.base_to_head("src/a.py", 9) is None
    assert lines.base_to_head("decoy.py", 9) == 9


def test_inserted_lines_shift_what_follows() -> None:
    lines = parse_diff(file_diff("src/a.py", "@@ -10,0 +11,3 @@"))
    assert [lines.base_to_head("src/a.py", n) for n in (9, 10, 11, 20)] == [9, 10, 14, 23]


def test_insertion_at_the_top_shifts_everything() -> None:
    lines = parse_diff(file_diff("src/a.py", "@@ -0,0 +1,3 @@"))
    assert lines.base_to_head("src/a.py", 1) == 4


def test_deleted_lines_are_touched_and_later_lines_move_up() -> None:
    lines = parse_diff(file_diff("src/a.py", "@@ -4,2 +3,0 @@"))
    assert [lines.base_to_head("src/a.py", n) for n in (3, 4, 5, 6)] == [3, None, None, 4]


def test_several_hunks_accumulate() -> None:
    hunks = ("@@ -2,0 +3,2 @@", "@@ -10,3 +12,1 @@", "@@ -30 +29,0 @@")
    lines = parse_diff(file_diff("src/a.py", *hunks))
    asked = (2, 3, 9, 10, 13, 20, 30, 31)
    assert [lines.base_to_head("src/a.py", n) for n in asked] == [2, 5, 11, None, 13, 20, None, 30]


def test_a_file_without_hunks_keeps_its_lines() -> None:
    lines = parse_diff(file_diff("src/a.py", "@@ -1 +1 @@"))
    assert lines.base_to_head("src/other.py", 7) == 7


def test_a_new_file_has_no_baseline_lines() -> None:
    text = "\n".join(
        ["diff --git a/n.py b/n.py", "--- /dev/null", "+++ b/n.py", "@@ -0,0 +1,2 @@", ""]
    )
    lines = parse_diff(text)
    assert lines.base_to_head("n.py", 1) is None and lines.reliable


def test_a_deleted_file_is_ignored() -> None:
    text = "\n".join(
        ["diff --git a/d.py b/d.py", "--- a/d.py", "+++ /dev/null", "@@ -1,2 +0,0 @@", ""]
    )
    assert parse_diff(text).files == {}


def test_a_rename_with_edits_is_keyed_by_the_new_path() -> None:
    text = "\n".join(
        [
            "diff --git a/old.py b/new.py",
            "similarity index 90%",
            "rename from old.py",
            "rename to new.py",
            "--- a/old.py",
            "+++ b/new.py",
            "@@ -3 +3 @@",
            "",
        ]
    )
    lines = parse_diff(text)
    assert lines.renames == {"new.py": "old.py"}
    assert lines.base_to_head("new.py", 3) is None and lines.base_to_head("new.py", 4) == 4


def test_a_pure_rename_is_a_rename_with_identity_lines() -> None:
    text = "diff --git a/o.py b/n.py\nsimilarity index 100%\nrename from o.py\nrename to n.py\n"
    lines = parse_diff(text)
    assert lines.renames == {"n.py": "o.py"} and lines.base_to_head("n.py", 9) == 9


def test_paths_with_spaces_are_read_despite_the_tab_git_appends() -> None:
    lines = parse_diff("--- a/src/a b.py\t\n+++ b/src/a b.py\t\n@@ -1 +1 @@\n")
    assert lines.base_to_head("src/a b.py", 1) is None and lines.reliable


def test_a_quoted_non_ascii_path_is_decoded_and_mapped() -> None:
    text = (
        'diff --git "a/caf\\303\\251.py" "b/caf\\303\\251.py"\n'
        '--- "a/caf\\303\\251.py"\n+++ "b/caf\\303\\251.py"\n@@ -5 +5 @@\n'
    )
    lines = parse_diff(text)
    assert lines.reliable
    assert [lines.base_to_head("caf\u00e9.py", n) for n in (4, 5, 6)] == [4, None, 6]


def test_other_escapes_in_a_quoted_path_are_decoded() -> None:
    text = '--- "a/a\\tb\\"c\\\\d.py"\n+++ "b/a\\tb\\"c\\\\d.py"\n@@ -1 +1 @@\n'
    lines = parse_diff(text)
    assert lines.reliable and lines.base_to_head('a\tb"c/d.py', 1) is None


def test_a_quoted_rename_is_decoded() -> None:
    lines = parse_diff('rename from "x\\303\\251.py"\nrename to y.py\n')
    assert lines.reliable and lines.renames == {"y.py": "x\u00e9.py"}


def test_an_unrelated_quoted_path_does_not_disturb_other_files() -> None:
    quoted = '--- "a/caf\\303\\251.py"\n+++ "b/caf\\303\\251.py"\n@@ -1 +1 @@\n'
    lines = parse_diff(quoted + file_diff("src/a.py", "@@ -5 +5 @@"))
    assert lines.reliable and lines.base_to_head("src/a.py", 5) is None


@pytest.mark.parametrize(
    "text",
    [
        '--- "a/caf\\303.py"\n+++ b/ok.py\n',  # not valid UTF-8
        '--- "a/x\\qy.py"\n+++ b/ok.py\n',  # unknown escape
        '--- "a/unterminated.py\n+++ b/ok.py\n',
        '--- a/ok.py\n+++ "b/../escape.py"\n',
        'rename from "x.py\nrename to y.py\n',
    ],
)
def test_a_path_that_cannot_be_decoded_makes_the_map_unreliable(text: str) -> None:
    assert parse_diff(text).reliable is False


def test_unsafe_paths_make_the_map_unreliable() -> None:
    assert parse_diff("--- a/ok.py\n+++ b/../escape.py\n@@ -1 +1 @@\n").reliable is False


def test_garbage_gives_an_empty_reliable_map() -> None:
    lines = parse_diff("nothing\nto see\n@@ -1 +1 @@\n")
    assert lines == LineMap()


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_it_agrees_with_what_real_git_prints(tmp_path: Path) -> None:
    def git(*args: str) -> str:
        done = subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.test", *args],
            cwd=tmp_path,
            check=True,
            capture_output=True,
            text=True,
        )
        return done.stdout

    git("init", "-q", "-b", "main")
    (tmp_path / "a.py").write_text("".join(f"line{i}\n" for i in range(1, 21)))
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    base = git("rev-parse", "HEAD").strip()
    body = [f"line{i}\n" for i in range(1, 21)]
    body[4] = "changed5\n"  # line 5 edited
    body.insert(9, "added-a\nadded-b\n")  # two lines inserted before old line 10
    del body[14 + 1]  # old line 15 removed (index shifted by the insert's single list slot)
    (tmp_path / "a.py").write_text("".join(body))
    git("mv", "a.py", "b.py")
    git("add", "-A")
    git("commit", "-q", "-m", "head")
    lines = parse_diff(git("diff", "-U0", "-M", base, "HEAD"), strict=True)
    assert lines.reliable
    assert lines.reliable and lines.renames == {"b.py": "a.py"}
    new_text = (tmp_path / "b.py").read_text().splitlines()
    for old_no in range(1, 21):
        mapped = lines.base_to_head("b.py", old_no)
        if mapped is not None:
            assert new_text[mapped - 1] == f"line{old_no}", (old_no, mapped)
    assert lines.base_to_head("b.py", 5) is None


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
@pytest.mark.skipif(sys.platform == "win32", reason="quotes and non-ASCII names in file names")
def test_it_reads_paths_real_git_quotes(tmp_path: Path) -> None:
    def git(*args: str) -> str:
        done = subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.test", *args],
            cwd=tmp_path,
            check=True,
            capture_output=True,
            text=True,
        )
        return done.stdout

    name = 'café "q".py'
    git("init", "-q", "-b", "main")
    (tmp_path / name).write_text("a\nb\nc\n")
    (tmp_path / "plain.py").write_text("a\nb\nc\n")
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    base = git("rev-parse", "HEAD").strip()
    (tmp_path / name).write_text("a\nB\nc\n")
    (tmp_path / "plain.py").write_text("a\nb\nC\n")
    git("commit", "-q", "-am", "head")
    text = git("diff", "-U0", "-M", base, "HEAD")
    assert '"' in text.splitlines()[0]  # git really quoted the name
    lines = parse_diff(text)
    assert lines.reliable
    assert [lines.base_to_head(name, n) for n in (1, 2, 3)] == [1, None, 3]
    assert [lines.base_to_head("plain.py", n) for n in (1, 2, 3)] == [1, 2, None]
