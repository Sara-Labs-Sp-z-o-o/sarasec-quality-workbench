"""Shared helpers of the default bundle scripts (E-BPR03). All inputs are synthetic."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import _bundle
import pytest
from _bundle import Artifact, CheckError, Result

SYMLINKS = pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")


@pytest.fixture
def cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    monkeypatch.chdir(root)
    return root


# ---- text and findings -----------------------------------------------------------------


def test_clean_removes_control_characters_and_bounds_length() -> None:
    assert _bundle.clean("a\x1b[31mb\x00c\nd", 50) == "a [31mb c d"
    assert len(_bundle.clean("x" * 1000, 400)) == 400


def test_finding_conforms_to_the_protocol_limits() -> None:
    f = _bundle.finding(
        "E 501!", "low", "a.py", "m" * 5000, line=0, symbol="s" * 999, diagnostic="d" * 999
    )
    assert f["rule_id"] == "E_501_" and "span" not in f, "a line below 1 is dropped, not sent"
    assert len(f["message"]) == 400 and len(f["symbol"]) == 256
    assert len(f["source_diagnostic_id"]) == 128
    spanned = _bundle.finding("R", "low", "a.py", "m", line=5, end_line=3)
    assert spanned["span"] == {"line_start": 5}, "an end before the start is dropped"


def test_booleans_are_not_line_numbers() -> None:
    assert "span" not in _bundle.finding("R", "low", "a.py", "m", line=True)


def _run(result: Result, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]):  # type: ignore[no-untyped-def]
    monkeypatch.setenv("SARASEC_PROTOCOL", "1")
    monkeypatch.setenv("SARASEC_CHECK_ID", "demo")
    monkeypatch.setenv("SARASEC_CHECK_CONFIG", "{}")
    code = _bundle.main(lambda _: result)
    return code, capsys.readouterr()


def test_main_emits_sorted_protocol_output(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    findings = [
        _bundle.finding("B", "low", "b.py", "m", line=1),
        _bundle.finding("A", "low", "a.py", "m", line=9),
        _bundle.finding("A", "low", "a.py", "m", line=2),
    ]
    code, out = _run(
        Result(findings, 3, "files", "detail", "1.0", {"tool": "1.0"}), monkeypatch, capsys
    )
    body = json.loads(out.out)
    assert code == 0 and body["protocol"] == 1 and body["check"] == "demo"
    assert [(f["path"], f["span"]["line_start"]) for f in body["findings"]] == [
        ("a.py", 2),
        ("a.py", 9),
        ("b.py", 1),
    ]
    assert body["coverage"] == {"analyzed": 3, "unit": "files", "detail": "detail"}
    assert body["scanner_versions"] == {"tool": "1.0"} and body["tool_version"] == "1.0"


def test_main_truncates_to_the_host_limit_and_says_so(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    many = [_bundle.finding("R", "low", f"f{i:05}.py", "m") for i in range(1005)]
    code, out = _run(Result(many, 1), monkeypatch, capsys)
    body = json.loads(out.out)
    assert code == 0 and len(body["findings"]) == _bundle.MAX_FINDINGS
    assert "truncated to 1000 of 1005" in body["coverage"]["detail"]


def test_main_turns_a_check_error_into_a_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SARASEC_PROTOCOL", "1")
    monkeypatch.setenv("SARASEC_CHECK_ID", "demo")
    monkeypatch.setenv("SARASEC_CHECK_CONFIG", "{}")

    def boom(_: dict[str, object]) -> Result:
        raise CheckError("cannot be trusted")

    assert _bundle.main(boom) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and "cannot be trusted" in captured.err


@pytest.mark.parametrize(
    ("protocol", "config"), [("2", "{}"), ("1", "[]"), ("1", "not json"), (None, "{}")]
)
def test_request_rejects_malformed_requests(
    protocol: str | None, config: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SARASEC_PROTOCOL", raising=False)
    if protocol:
        monkeypatch.setenv("SARASEC_PROTOCOL", protocol)
    monkeypatch.setenv("SARASEC_CHECK_ID", "demo")
    monkeypatch.setenv("SARASEC_CHECK_CONFIG", config)
    with pytest.raises(CheckError):
        _bundle.request()


# ---- paths -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad", ["", "/etc/passwd", "../x", "a/../../x", "~/x", "C:/x", "a\x00b", "a\nb"]
)
def test_safe_relative_refuses_unsafe_paths(bad: str) -> None:
    with pytest.raises(CheckError):
        _bundle.safe_relative(bad)


def test_safe_relative_normalizes_and_protects_option_like_names() -> None:
    assert _bundle.safe_relative("./a//b\\c.py") == "a/b/c.py"
    assert _bundle.safe_relative("-rf") == "./-rf"


def test_locate_maps_ci_paths_onto_the_checkout(cwd: Path) -> None:
    (cwd / "src" / "pkg").mkdir(parents=True)
    (cwd / "src" / "pkg" / "a.py").write_text("x = 1\n")
    root = str(cwd)
    assert _bundle.locate("src/a.py", root) == "src/a.py"
    assert _bundle.locate(f"{root}/src/pkg/a.py", root) == "src/pkg/a.py"
    assert _bundle.locate("/home/runner/work/x/x/src/pkg/a.py", root) == "src/pkg/a.py"
    assert _bundle.locate("D:\\a\\x\\src\\pkg\\a.py", root) == "src/pkg/a.py"
    assert _bundle.locate("/home/runner/work/x/x/src/gone.py", root) is None
    assert _bundle.locate("../x.py", root) is None
    assert _bundle.locate("src/../../x.py", root) is None
    assert _bundle.locate("", root) is None


def test_locate_strips_a_windows_checkout_prefix() -> None:
    root = "C:\\work\\repo"
    assert _bundle.locate("C:\\work\\repo\\src\\a.py", root) == "src/a.py"
    assert _bundle.locate("c:/work/repo/src/a.py", "C:/work/repo") == "src/a.py"
    assert _bundle.locate("C:\\work\\repo", root) is None, "the root itself is not a file"


def test_glob_match_separates_segments_from_double_star() -> None:
    assert _bundle.glob_match("src/*.py", "src/a.py")
    assert not _bundle.glob_match("src/*.py", "src/pkg/a.py")
    assert _bundle.glob_match("src/**", "src/pkg/deep/a.py")
    assert _bundle.glob_match("**/a.py", "a.py") and _bundle.glob_match("**/a.py", "x/y/a.py")
    assert _bundle.glob_match("a?.py", "ab.py") and not _bundle.glob_match("a?.py", "a/.py")
    assert not _bundle.glob_match("src/*.py", "src/a.pyc"), "dots are literal"


# ---- artifacts -------------------------------------------------------------------------


def test_find_artifacts_reads_sorted_files_and_reports_missing_patterns(cwd: Path) -> None:
    (cwd / "reports").mkdir()
    (cwd / "reports" / "b.xml").write_text("<b/>")
    (cwd / "reports" / "a.xml").write_text("<a/>")
    found = _bundle.find_artifacts(["reports/*.xml", "reports/a.xml", "nope/*.xml", "gone.json"])
    assert [a.path for a in found.found] == ["reports/a.xml", "reports/b.xml"]
    assert found.missing == ("nope/*.xml", "gone.json")
    again = _bundle.find_artifacts(["reports/a.xml", "reports/b.xml"])
    assert found.fingerprint() == again.fingerprint(), "the set identity ignores how it was found"
    (cwd / "reports" / "a.xml").write_text("<changed/>")
    assert _bundle.find_artifacts(["reports/*.xml"]).fingerprint() != found.fingerprint()


@pytest.mark.parametrize("bad", ["../x.xml", "/etc/hosts", "a/../../b"])
def test_find_artifacts_refuses_paths_outside_the_checkout(cwd: Path, bad: str) -> None:
    with pytest.raises(CheckError):
        _bundle.find_artifacts([bad])


@SYMLINKS
def test_find_artifacts_refuses_symlinks(cwd: Path, tmp_path: Path) -> None:
    secret = tmp_path / "secret.xml"
    secret.write_text("<x/>")
    (cwd / "link.xml").symlink_to(secret)
    with pytest.raises(CheckError, match="symbolic link"):
        _bundle.find_artifacts(["link.xml"])
    (cwd / "dir").symlink_to(tmp_path)
    with pytest.raises(CheckError, match="symbolic link"):
        _bundle.find_artifacts(["dir/secret.xml"])


def test_find_artifacts_refuses_oversized_files_and_directories(cwd: Path) -> None:
    (cwd / "big.xml").write_bytes(b"x" * (_bundle.MAX_ARTIFACT_BYTES + 1))
    with pytest.raises(CheckError, match="larger than 8 MiB"):
        _bundle.find_artifacts(["big.xml"])
    (cwd / "d").mkdir()
    with pytest.raises(CheckError, match="directory"):
        _bundle.find_artifacts(["d"])


def test_find_artifacts_caps_the_number_of_reports(cwd: Path) -> None:
    for i in range(_bundle.MAX_ARTIFACTS + 1):
        (cwd / f"r{i:03}.xml").write_text("<r/>")
    with pytest.raises(CheckError, match="more than"):
        _bundle.find_artifacts(["*.xml"])


# ---- parsing ---------------------------------------------------------------------------


def _artifact(data: bytes) -> Artifact:
    return Artifact("r.xml", data, "0" * 64)


def test_parse_xml_accepts_plain_reports() -> None:
    assert _bundle.parse_xml(_artifact(b'<testsuite tests="1"/>')).tag == "testsuite"


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(
            b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>', id="entity"
        ),
        pytest.param(b'<!DOCTYPE x SYSTEM "http://example.invalid/x.dtd"><x/>', id="external-dtd"),
        pytest.param(
            '<?xml version="1.0" encoding="utf-16"?><!DOCTYPE x [<!ENTITY a "b">]><x/>'.encode(
                "utf-16"
            ),
            id="utf-16",
        ),
    ],
)
def test_parse_xml_refuses_dtds_and_entities(data: bytes) -> None:
    with pytest.raises(CheckError, match="DTD|entity|XML"):
        _bundle.parse_xml(_artifact(data))


def test_parse_xml_reports_malformed_input() -> None:
    with pytest.raises(CheckError, match="well-formed"):
        _bundle.parse_xml(_artifact(b"<a><b></a>"))


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"{", id="truncated"),
        pytest.param(b"\xff\xfe", id="not-utf8"),
        pytest.param(b"[" * 100000, id="deeply-nested"),
    ],
)
def test_parse_json_reports_malformed_input(data: bytes) -> None:
    with pytest.raises(CheckError, match="not valid JSON"):
        _bundle.parse_json(Artifact("r.json", data, "0" * 64))


def test_option_paths_validates_types() -> None:
    assert _bundle.option_paths({"reports": ["a"]}, "reports") == ["a"]
    assert _bundle.option_paths({}, "reports") == []
    for bad in ("a", [1], {"a": 1}):
        with pytest.raises(CheckError):
            _bundle.option_paths({"reports": bad}, "reports")


def test_run_tool_reports_missing_and_oversized_tools() -> None:
    with pytest.raises(CheckError, match="required tool not found"):
        _bundle.run_tool(["definitely-not-a-tool-xyz"])
    proc = _bundle.run_tool([sys.executable, "-c", "print('ok')"])
    assert proc.returncode == 0 and proc.stdout.strip() == b"ok"
    with pytest.raises(CheckError, match="timed out"):
        _bundle.run_tool([sys.executable, "-c", "import time; time.sleep(30)"], timeout=1)


FLOOD = "import sys\nwhile True:\n    sys.{stream}.write('x' * 65536)\n    sys.{stream}.flush()\n"


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_run_tool_stops_a_tool_that_floods_either_stream(stream: str) -> None:
    started = time.monotonic()
    with pytest.raises(CheckError, match="more output than allowed"):
        _bundle.run_tool(
            [sys.executable, "-c", FLOOD.format(stream=stream)],
            timeout=60,
            max_stdout=1_000_000,
            max_stderr=200_000,
        )
    assert time.monotonic() - started < 30, "the tool is killed, not waited for"


def test_run_tool_closes_stdin_and_returns_both_streams() -> None:
    code = """
import sys
assert sys.stdin.read() == ""
print("out")
print("err", file=sys.stderr)
sys.exit(3)
"""
    proc = _bundle.run_tool(
        [sys.executable, "-c", code], max_stdout=100, max_stderr=100, timeout=10
    )
    assert (proc.returncode, proc.stdout.strip(), proc.stderr.strip()) == (3, b"out", b"err")


def test_file_digest_is_short_and_stable(tmp_path: Path) -> None:
    f = tmp_path / "c.toml"
    f.write_text("a = 1\n")
    digest = _bundle.file_digest(f)
    assert digest is not None and digest.startswith("sha256:") and len(digest) == 19
    assert _bundle.file_digest(tmp_path / "missing") is None
    assert os.path.exists(f)


# ---- source walking --------------------------------------------------------------------


def _tree(root: Path, names: list[str]) -> None:
    for name in names:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x = 1\n")


def test_walk_source_lists_matching_files_sorted_and_skips_vendored_directories(cwd: Path) -> None:
    _tree(cwd, ["b.py", "a.py", "pkg/c.py", "node_modules/d.py", ".venv/e.py", "pkg/n.txt"])
    walk = _bundle.walk_source((".py",))
    assert walk.files == ("a.py", "b.py", "pkg/c.py")
    assert walk.skipped == () and not walk.truncated


def test_walk_source_include_and_exclude_take_paths_directories_and_globs(cwd: Path) -> None:
    _tree(cwd, ["src/a.py", "src/gen/b.py", "tests/t.py", "top.py"])
    assert _bundle.walk_source((".py",), include=["src"]).files == ("src/a.py", "src/gen/b.py")
    assert _bundle.walk_source((".py",), include=["src"], exclude=["src/gen"]).files == (
        "src/a.py",
    )
    assert _bundle.walk_source((".py",), exclude=["**/t.py", "top.py"]).files == (
        "src/a.py",
        "src/gen/b.py",
    )


def test_walk_source_rejects_paths_that_leave_the_repository(cwd: Path) -> None:
    with pytest.raises(CheckError):
        _bundle.walk_source((".py",), include=["../outside"])


def test_walk_source_reports_oversized_files_instead_of_reading_them(cwd: Path) -> None:
    _tree(cwd, ["ok.py"])
    (cwd / "big.py").write_bytes(b"#" * (_bundle.MAX_SOURCE_BYTES + 1))
    walk = _bundle.walk_source((".py",))
    assert walk.files == ("ok.py",)
    assert walk.skipped == (_bundle.Skip("big.py", "larger than 1 MiB"),)


@SYMLINKS
def test_walk_source_never_follows_links(cwd: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("x = 1\n")
    _tree(cwd, ["a.py"])
    (cwd / "link.py").symlink_to(outside / "secret.py")
    (cwd / "linkdir").symlink_to(outside, target_is_directory=True)
    walk = _bundle.walk_source((".py",))
    assert walk.files == ("a.py",)
    assert sorted(walk.skipped) == [
        _bundle.Skip("link.py", "not a regular file"),
        _bundle.Skip("linkdir", "symbolic link to a directory is not followed"),
    ]
    excluded = _bundle.walk_source((".py",), exclude=["linkdir"])
    assert [s.path for s in excluded.skipped] == ["link.py"]
    narrowed = _bundle.walk_source((".py",), include=["a.py"])
    assert narrowed.skipped == (), "a link outside the selected paths is not the check's business"


def test_walk_source_stops_at_the_file_limit_and_says_so(
    cwd: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _tree(cwd, [f"f{i}.py" for i in range(5)])
    monkeypatch.setattr(_bundle, "MAX_SOURCE_FILES", 3)
    walk = _bundle.walk_source((".py",))
    assert len(walk.files) == 3 and walk.truncated


def test_read_source_returns_none_for_text_that_is_not_utf8(cwd: Path) -> None:
    (cwd / "ok.py").write_bytes("x = 'é'\n".encode())
    (cwd / "bad.py").write_bytes(b"x = '\xff'\n")
    assert _bundle.read_source("ok.py") == "x = 'é'\n"
    assert _bundle.read_source("bad.py") is None
    assert _bundle.read_source("missing.py") is None


def test_scan_result_reports_coverage_only_when_every_file_was_examined() -> None:
    walk = _bundle.Walk(("a.py", "b.py"), (), False)
    full = _bundle.scan_result([], walk, 2)
    assert (full.analyzed, full.unit) == (2, "files")

    partial = _bundle.scan_result([], walk, 1, unparsed=["b.py"])
    assert partial.analyzed == 0 and "b.py: could not be parsed" in (partial.detail or "")

    skipped = _bundle.scan_result(
        [], _bundle.Walk(("a.py",), (_bundle.Skip("big.py", "larger than 1 MiB"),), False), 1
    )
    assert skipped.analyzed == 0 and "big.py" in (skipped.detail or "")

    cut = _bundle.scan_result([], _bundle.Walk(("a.py",), (), True), 1)
    assert cut.analyzed == 0 and "narrow the paths" in (cut.detail or "")


def test_scan_result_keeps_the_findings_it_was_given() -> None:
    found = [_bundle.finding("r", "low", "a.py", "m")]
    result = _bundle.scan_result(
        found, _bundle.Walk((), (_bundle.Skip("x.py", "cannot be read"),), False), 0
    )
    assert result.findings == found and result.analyzed == 0


# ---- tool options ----------------------------------------------------------------------


def test_run_tool_runs_in_the_given_directory_with_the_given_environment(tmp_path: Path) -> None:
    code = "import os,sys;sys.stdout.write(os.getcwd()+'|'+os.environ.get('X',''))"
    done = _bundle.run_tool(
        [sys.executable, "-c", code], cwd=str(tmp_path), env={**os.environ, "X": "1"}, timeout=30
    )
    assert done.stdout.decode().endswith("|1")
    assert os.path.realpath(done.stdout.decode().split("|")[0]) == os.path.realpath(tmp_path)


def test_run_tool_timeouts_have_their_own_error_type() -> None:
    with pytest.raises(_bundle.ToolTimeout):
        _bundle.run_tool([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.5)
    assert issubclass(_bundle.ToolTimeout, CheckError)


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX permissions and a non-root user",
)
def test_walk_source_reports_a_directory_it_cannot_list(cwd: Path) -> None:
    _tree(cwd, ["ok.py", "locked/hidden.py"])
    (cwd / "locked").chmod(0o000)
    try:
        walk = _bundle.walk_source((".py",))
        excluded = _bundle.walk_source((".py",), exclude=["locked"])
    finally:
        (cwd / "locked").chmod(0o755)
    assert walk.files == ("ok.py",)
    assert walk.skipped == (_bundle.Skip("locked", "directory cannot be listed"),)
    assert excluded.skipped == ()
    assert _bundle.scan_result([], walk, 1).analyzed == 0


def test_skip_text_is_bounded_and_printable() -> None:
    text = _bundle.Skip("a/" * 100 + "x\x1b[2J.py", "reason").text()
    assert len(text) <= 130 and "\x1b" not in text


@pytest.mark.skipif(sys.platform == "win32", reason="process groups are POSIX")
def test_run_tool_kills_a_descendant_that_keeps_the_pipes_open() -> None:
    """A background child holding stdout must not stall the call or outlive it."""
    marker = "sarasec-orphan-probe"
    code = (
        "import subprocess,sys;"
        f"subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)  # {marker}']);"
        "print('done')"
    )
    started = time.monotonic()
    done = _bundle.run_tool([sys.executable, "-c", code], timeout=20)
    assert done.stdout.strip() == b"done"
    assert time.monotonic() - started < 10, "the descendant held the call open"
    left = subprocess.run(["pgrep", "-f", marker], capture_output=True, text=True).stdout.split()
    assert left == [], "the descendant was left running"


@pytest.mark.skipif(sys.platform == "win32", reason="process groups are POSIX")
def test_run_tool_timeout_also_kills_what_the_tool_started() -> None:
    marker = "sarasec-orphan-probe-2"
    code = (
        "import subprocess,sys,time;"
        f"subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)  # {marker}']);"
        "time.sleep(30)"
    )
    started = time.monotonic()
    with pytest.raises(_bundle.ToolTimeout):
        _bundle.run_tool([sys.executable, "-c", code], timeout=1)
    assert time.monotonic() - started < 10
    assert subprocess.run(["pgrep", "-f", marker], capture_output=True).stdout.split() == []


LINUX_ONLY = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="process containment needs Linux /proc"
)
MACOS_ONLY = pytest.mark.skipif(sys.platform != "darwin", reason="best-effort containment is macOS")


# How a test command can get a process out of reach of a group kill and of an environment tag.
DETACHED = {
    "new session": "subprocess.Popen([sys.executable,'-c',C],start_new_session=True)",
    "new session, empty environment": (
        "subprocess.Popen([sys.executable,'-c',C],start_new_session=True,env={})"
    ),
    "daemon double fork, environment cleared": (
        "(os.fork() or (os.setsid(),os.fork() or os.execve(sys.executable,"
        "[sys.executable,'-c',C],{}),os._exit(0)) or os._exit(0))"
    ),
}


def _detaching_command(how: str, marker: Path, tail: str) -> list[str]:
    child = f"import time,pathlib;time.sleep(1.5);pathlib.Path({str(marker)!r}).write_text('x')"
    start = DETACHED[how].replace("C", repr(child))
    return [sys.executable, "-c", f"import os,subprocess,sys;{start};{tail}"]


@LINUX_ONLY
@pytest.mark.parametrize("how", list(DETACHED))
def test_contain_stops_a_descendant_however_it_detached(how: str, tmp_path: Path) -> None:
    marker = tmp_path / "survived"
    command = _detaching_command(how, marker, "print('done')")
    done = _bundle.run_tool(command, timeout=20, contain=True)
    assert done.stdout.strip() == b"done"
    time.sleep(2.5)
    assert not marker.exists(), "the detached descendant kept running"


@LINUX_ONLY
@pytest.mark.parametrize("how", list(DETACHED))
def test_contain_also_stops_a_detached_descendant_after_a_timeout(how: str, tmp_path: Path) -> None:
    marker = tmp_path / "survived"
    command = _detaching_command(how, marker, "import time;time.sleep(30)")
    with pytest.raises(_bundle.ToolTimeout):
        _bundle.run_tool(command, timeout=1, contain=True)
    time.sleep(2.5)
    assert not marker.exists()


@LINUX_ONLY
def test_contain_leaves_processes_that_were_already_running_alone() -> None:
    bystander = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"])
    try:
        _bundle.run_tool([sys.executable, "-c", "pass"], contain=True)
        assert bystander.poll() is None, "a process the tool did not start was killed"
    finally:
        bystander.kill()
        bystander.wait()


@LINUX_ONLY
def test_contain_reaps_what_it_adopted_and_gives_up_the_subreaper_role() -> None:
    import ctypes

    def is_subreaper() -> bool:
        flag = ctypes.c_int(-1)
        assert (
            ctypes.CDLL(None).prctl(37, ctypes.byref(flag), 0, 0, 0) == 0
        )  # PR_GET_CHILD_SUBREAPER
        return bool(flag.value)

    before = is_subreaper()
    command = _detaching_command(
        "daemon double fork, environment cleared", Path("/nonexistent"), "pass"
    )
    _bundle.run_tool(command, timeout=20, contain=True)
    assert is_subreaper() == before
    assert not [p for p, state in _bundle._descendants().items() if state == "Z"], "zombie left"


def test_contain_is_an_error_where_detached_processes_cannot_be_found(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "freebsd14")
    with pytest.raises(CheckError, match=r"needs Linux \(/proc\) or macOS"):
        _bundle.run_tool([sys.executable, "-c", "pass"], contain=True)


def test_only_linux_claims_to_stop_every_process(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    assert _bundle.containment_note() == ""
    monkeypatch.setattr(sys, "platform", "darwin")
    assert "best effort on macOS" in _bundle.containment_note()


# On macOS a process whose parent exits is adopted by launchd, so these are found by the tag in
# their environment, by their working directory or by having been seen as descendants. A process
# that did none of that is out of reach there, which is why the result says "best effort".
@MACOS_ONLY
@pytest.mark.parametrize("how", list(DETACHED))
def test_best_effort_containment_stops_what_it_can_find(how: str, tmp_path: Path) -> None:
    marker = tmp_path / "survived"
    command = _detaching_command(how, marker, "print('done')")
    done = _bundle.run_tool(command, timeout=20, cwd=str(tmp_path), contain=True)
    assert done.stdout.strip() == b"done"
    time.sleep(2.5)
    assert not marker.exists(), "the detached descendant kept running"


@MACOS_ONLY
@pytest.mark.parametrize("how", list(DETACHED))
def test_best_effort_containment_stops_a_detached_descendant_after_a_timeout(
    how: str, tmp_path: Path
) -> None:
    marker = tmp_path / "survived"
    command = _detaching_command(how, marker, "import time;time.sleep(30)")
    with pytest.raises(_bundle.ToolTimeout):
        _bundle.run_tool(command, timeout=1, cwd=str(tmp_path), contain=True)
    time.sleep(2.5)
    assert not marker.exists()


@MACOS_ONLY
def test_best_effort_containment_remembers_a_descendant_that_was_orphaned(tmp_path: Path) -> None:
    """Seen as a child while its parent ran, with no tag and no shared working directory."""
    marker = tmp_path / "survived"
    child = f"import time,pathlib;time.sleep(2);pathlib.Path({str(marker)!r}).write_text('x')"
    code = (
        "import os,subprocess,sys,time;"
        f"subprocess.Popen([sys.executable,'-c',{child!r}],cwd='/',env={{}},start_new_session=True);"
        "time.sleep(0.5)"  # the parent outlives the child by longer than a poll
    )
    _bundle.run_tool([sys.executable, "-c", code], timeout=20, contain=True)
    time.sleep(3)
    assert not marker.exists()


@MACOS_ONLY
def test_best_effort_containment_leaves_processes_that_were_already_running_alone() -> None:
    bystander = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"])
    try:
        _bundle.run_tool([sys.executable, "-c", "pass"], contain=True)
        assert bystander.poll() is None, "a process the tool did not start was killed"
    finally:
        bystander.kill()
        bystander.wait()


def _orphan(cwd: str, env: dict[str, str], stdout_fd: int | None = None) -> int:
    """Start a process that is orphaned at once, in its own session, and return its pid."""
    out = "int(sys.argv[1])" if stdout_fd is not None else "subprocess.DEVNULL"
    code = (
        "import subprocess,sys;"
        "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'],"
        f"stdin=subprocess.DEVNULL,stdout={out},stderr=subprocess.DEVNULL,"
        f"cwd={cwd!r},env={env!r},start_new_session=True);print(p.pid)"
    )
    argv = [sys.executable, "-c", code] + ([] if stdout_fd is None else [str(stdout_fd)])
    pass_fds = () if stdout_fd is None else (stdout_fd,)
    done = subprocess.run(argv, capture_output=True, check=True, pass_fds=pass_fds)
    return int(done.stdout)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@MACOS_ONLY
def test_best_effort_containment_leaves_an_unrelated_new_orphan_alone(tmp_path: Path) -> None:
    """New, orphaned and owned by the same user is not enough: it must also match the tool."""
    guard = _bundle._BestEffortContainment(str(tmp_path))
    pid = _orphan("/", {})  # after the guard: new, but nothing ties it to the run
    try:
        guard.sweep()
        assert _alive(pid), "a process the tool did not start was killed"
    finally:
        os.kill(pid, 9)  # SIGKILL, which Windows does not define


@MACOS_ONLY
@pytest.mark.parametrize("sign", ["the environment tag", "the working directory", "the pipes"])
def test_each_sign_alone_is_enough_to_find_an_orphan(sign: str, tmp_path: Path) -> None:
    guard = _bundle._BestEffortContainment(str(tmp_path))
    read_end, write_end = os.pipe()
    try:
        guard.pipes(read_end)  # the tool's output is read from here
        if sign == "the environment tag":
            pid = _orphan("/", guard.tag({}))
        elif sign == "the working directory":
            pid = _orphan(str(tmp_path), {})
        else:
            pid = _orphan("/", {}, write_end)
        try:
            assert pid in {ident[0] for ident in guard._left()}, f"not found by {sign}"
        finally:
            os.kill(pid, 9)  # SIGKILL, which Windows does not define
    finally:
        os.close(read_end)
        os.close(write_end)


@MACOS_ONLY
def test_the_tag_cannot_be_read_from_a_system_binary(tmp_path: Path) -> None:
    """Why the tag is only one of several signs: Apple's own binaries do not show it."""
    guard = _bundle._BestEffortContainment(str(tmp_path))
    plain = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(5)"], env=guard.tag({}))
    system = subprocess.Popen(["/bin/sleep", "5"], env=guard.tag({}))
    try:
        assert guard._tagged(plain.pid)
        assert not guard._tagged(system.pid)
    finally:
        plain.kill()
        system.kill()


@MACOS_ONLY
def test_a_broad_working_directory_is_never_used_to_recognise_a_process() -> None:
    for broad in ("/", os.path.expanduser("~")):
        assert _bundle._BestEffortContainment(broad)._cwd is None


@MACOS_ONLY
def test_a_process_that_cannot_be_found_never_hangs_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """It holds the output pipes, so the readers wait for it; the run must fail, not wait."""
    cls = _bundle._BestEffortContainment
    monkeypatch.setattr(cls, "observe", lambda self: None)
    monkeypatch.setattr(cls, "_holds_pipe", lambda self, pid: False)
    monkeypatch.setattr(cls, "_tagged", lambda self, pid: False)
    code = (
        "import subprocess,sys;"
        "subprocess.Popen([sys.executable,'-c','import time;time.sleep(12)'],cwd='/',env={},"
        "start_new_session=True)"
    )
    started = time.monotonic()
    with pytest.raises(CheckError, match="holds its output and was not found"):
        _bundle.run_tool([sys.executable, "-c", code], timeout=20, cwd=str(tmp_path), contain=True)
    assert time.monotonic() - started < 11


@MACOS_ONLY
def test_a_detached_process_holding_the_pipes_is_found_and_the_run_ends_promptly(
    tmp_path: Path,
) -> None:
    marker = tmp_path / "survived"
    child = f"import time,pathlib;time.sleep(2);pathlib.Path({str(marker)!r}).write_text('x')"
    code = (
        "import subprocess,sys;"
        f"subprocess.Popen([sys.executable,'-c',{child!r}],cwd='/',env={{}},start_new_session=True)"
    )
    started = time.monotonic()
    _bundle.run_tool([sys.executable, "-c", code], timeout=20, cwd=str(tmp_path), contain=True)
    assert time.monotonic() - started < 2
    time.sleep(3)
    assert not marker.exists()


@pytest.mark.skipif(
    not (sys.platform.startswith("linux") or sys.platform == "darwin"),
    reason="the exit watch exists on Linux and macOS",
)
def test_the_group_is_signalled_only_while_the_leader_is_unreaped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A reaped leader frees its PID and group ID, so the group must be signalled before that."""
    seen: list[int | None] = []
    original = _bundle._kill

    def spy(watch: _bundle._ExitWatch) -> None:
        seen.append(watch.proc.returncode)
        original(watch)

    monkeypatch.setattr(_bundle, "_kill", spy)
    done = _bundle.run_tool([sys.executable, "-c", "print('quick')"], timeout=20)
    assert done.stdout.strip() == b"quick" and done.returncode == 0
    assert seen == [None], "the leader was reaped before the group was signalled"
