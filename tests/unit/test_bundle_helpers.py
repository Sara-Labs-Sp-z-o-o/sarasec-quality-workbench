"""Shared helpers of the default bundle scripts (E-BPR03). All inputs are synthetic."""

from __future__ import annotations

import json
import os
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


def test_run_tool_returns_both_streams_within_the_caps() -> None:
    code = "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"
    proc = _bundle.run_tool([sys.executable, "-c", code], max_stdout=100, max_stderr=100)
    assert (proc.returncode, proc.stdout.strip(), proc.stderr.strip()) == (3, b"out", b"err")


def test_file_digest_is_short_and_stable(tmp_path: Path) -> None:
    f = tmp_path / "c.toml"
    f.write_text("a = 1\n")
    digest = _bundle.file_digest(f)
    assert digest is not None and digest.startswith("sha256:") and len(digest) == 19
    assert _bundle.file_digest(tmp_path / "missing") is None
    assert os.path.exists(f)
