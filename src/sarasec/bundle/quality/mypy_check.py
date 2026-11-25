"""quality.mypy: run mypy with the target's own configuration (plugin protocol 1).

mypy runs from the host's PATH and reads the target's configuration, so a strict setup stays
strict and its ``files``/``exclude`` choices apply. The number of source files mypy reports
having checked is the coverage. mypy runs in the host's Python environment: imports from the
target's own dependencies resolve only if they are installed there, otherwise mypy reports them
(``import-not-found``), which is shown as a finding rather than hidden. The type cache goes to
the private workspace because the checkout is read-only.
"""

from __future__ import annotations

import ast
import configparser
import contextlib
import os
import re
import stat
import sys
import tempfile
import tokenize
import tomllib
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import _bundle
from _bundle import CheckError, Result

_DIAGNOSTIC = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?:\d+:)? (?P<level>error|warning|note): (?P<msg>.*)$"
)
_CODE = re.compile(r"^(?P<msg>.*?)\s+\[(?P<code>[a-z0-9][a-z0-9-]*)\]$")
_SUCCESS = re.compile(r"^Success: no issues found in (\d+) source files?$")
_FAILED = re.compile(r"^Found (\d+) errors? in (\d+) files? \(checked (\d+) source files?\)$")
_BLOCKED = re.compile(
    r"^Found (\d+) errors? in (\d+) files? \(errors prevented further checking\)$"
)
_MISSING_TARGET = b"mypy: error: Missing target module, package, files, or command."
_LEVELS = {"error": "medium", "warning": "low"}


def config_note(root: Path) -> str | None:
    """Name and digest of the configuration mypy reads, in mypy's own precedence order."""
    for name, marker in (
        ("mypy.ini", None),
        (".mypy.ini", None),
        ("pyproject.toml", "[tool.mypy"),
        ("setup.cfg", "[mypy"),
    ):
        path = root / name
        if not path.is_file():
            continue
        if marker is not None and marker not in path.read_text("utf-8", "replace"):
            continue
        digest = _bundle.file_digest(path)
        return f"config {name} {digest}" if digest else None
    return None


_IMPORT_ERRORS = frozenset({"import", "import-not-found", "import-untyped"})


def _hides_dependency_types(options: Mapping[str, Any]) -> bool:
    for option, value in options.items():
        key = option.replace("-", "_")
        if key in {"ignore_missing_imports", "ignore_errors"}:
            if str(value).lower() in {"1", "yes", "true", "on"}:
                return True
        if key in {"no_ignore_missing_imports", "no_ignore_errors"}:
            if str(value).lower() in {"0", "no", "false", "off"}:
                return True
        if key != "disable_error_code":
            continue
        codes = value
        if isinstance(codes, str):
            codes = codes.split(",")
        if isinstance(codes, list) and any(str(code).strip() in _IMPORT_ERRORS for code in codes):
            return True
    return False


_TYPE_IGNORE = re.compile(r"#\s*type:\s*ignore\b(?:\s*\[([^\]]*)\])?")
_MYPY_DIRECTIVE = re.compile(r"#\s*mypy\s*:")
_MYPY_IMPORT_SUPPRESSION = re.compile(
    r"\b(?:(?:no_)?(?:ignore_missing_imports|ignore_errors)|disable_error_code)\b"
)


def _source_hides_dependency_types(path: Path) -> bool:
    """Inspect actual comments and track import statements across physical lines."""
    has_code = False
    in_import = False
    has_directive = False
    with tokenize.open(path) as source:

        def read_line() -> str:
            nonlocal has_directive
            line = source.readline()
            # Mypy reads these directives from raw lines, including multiline strings.
            directive = line.lstrip()
            if _MYPY_DIRECTIVE.match(directive) and _MYPY_IMPORT_SUPPRESSION.search(
                directive.replace("-", "_")
            ):
                has_directive = True
            return line

        for token in tokenize.generate_tokens(read_line):
            if has_directive:
                return True
            if token.type == tokenize.COMMENT:
                match = _TYPE_IGNORE.match(token.string)
                if match is None:
                    continue
                codes = {code.strip() for code in (match.group(1) or "").split(",")} - {""}
                if codes & _IMPORT_ERRORS or (not codes and (in_import or not has_code)):
                    return True
            elif token.type == tokenize.NEWLINE:
                in_import = False
            elif token.type not in (tokenize.NL, tokenize.ENCODING, tokenize.ENDMARKER):
                has_code = True
                if token.type == tokenize.NAME and token.string == "import":
                    in_import = True
    return has_directive


_SELECTED_SOURCE = re.compile(
    r"""^LOG:  Found source:\s+BuildSource\(path=('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"), module="""
)
_PARSED_SOURCE = re.compile(r"^LOG:  Parsing (.+) \(([^()]+)\)$")
_BUILD_COMPLETE = re.compile(
    r"^LOG:  Build finished in [\d.]+ seconds with (\d+) modules, and \d+ errors$"
)
_UNVERIFIED_SOURCES = "Windows mypy could not verify source-level import suppression"


def windows_analyzed_sources(root: Path, log: bytes, checked: int) -> set[Path] | None:
    """Use mypy's parse log only when it accounts for the entire non-incremental build."""
    try:
        root = root.absolute()
        selected = set()
        parsed: dict[str, str] = {}
        module_count = None
        for raw_line in log.splitlines():
            line = raw_line.decode("utf-8")
            if line.startswith("LOG:  Found source:"):
                source = _SELECTED_SOURCE.match(line)
                if source is None or module_count is not None:
                    return None
                path = Path(os.path.abspath(root / ast.literal_eval(source[1])))
                if not path.is_relative_to(root):
                    return None
                selected.add(path)
            elif line.startswith("LOG:  Parsing "):
                source = _PARSED_SOURCE.fullmatch(line)
                if source is None or module_count is not None:
                    return None
                # Parallel mypy can log the same parse in both coordinator and worker.
                if parsed.setdefault(source[2], source[1]) != source[1]:
                    return None
            elif line.startswith("LOG:  Build finished"):
                complete = _BUILD_COMPLETE.fullmatch(line)
                if complete is None or module_count is not None:
                    return None
                module_count = int(complete[1])
        if len(parsed) != module_count:
            return None

        paths = set()
        checkout_targets = set()
        for filename in parsed.values():
            # The sealed checkout has no reparse points. Avoid reopening its host-only ancestors.
            path = Path(os.path.abspath(root / filename))
            if not path.is_relative_to(root):
                continue
            checkout_targets.add(path)
            try:
                mode = path.stat().st_mode
            except FileNotFoundError:
                # Mypy synthesizes empty package initializers for some package roots.
                if path.name == "__init__.py" and path.parent.is_dir():
                    continue
                raise
            if stat.S_ISREG(mode):
                paths.add(path)
            elif not stat.S_ISDIR(mode):
                return None
        if not paths or len(selected) != checked or not selected <= checkout_targets:
            return None
        return paths
    except (OSError, ValueError, SyntaxError, RuntimeError):
        return None


def windows_source_coverage_problem(sources: Iterable[Path]) -> str | None:
    """Check staged checkout sources for comments that can hide unresolved imports."""
    try:
        if any(_source_hides_dependency_types(source) for source in sources):
            return (
                "Windows mypy cannot verify dependency type coverage because "
                "source comments can suppress import errors"
            )
    except (OSError, SyntaxError, UnicodeError, tokenize.TokenError):
        return _UNVERIFIED_SOURCES
    return None


def windows_config(root: Path) -> tuple[str, str | None]:
    """Select and inspect the same repository config that the staged mypy will read."""
    for name in ("mypy.ini", ".mypy.ini", "pyproject.toml", "setup.cfg"):
        path = root / name
        if not path.is_file():
            continue
        try:
            with path.open("rb") as file:
                data = file.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                return "", f"{name} exceeds the Windows mypy configuration size limit"
            text = data.decode("utf-8")
            if path.suffix == ".toml":
                tool = tomllib.loads(text).get("tool", {})
                if not isinstance(tool, dict) or "mypy" not in tool:
                    continue
                options = tool["mypy"]
                if not isinstance(options, dict):
                    return "", f"{name} has an invalid mypy configuration section"
                overrides = options.get("overrides", [])
                if not isinstance(overrides, list) or any(
                    not isinstance(override, dict) for override in overrides
                ):
                    return "", f"{name} has invalid mypy module overrides"
            else:
                parser = configparser.RawConfigParser()
                parser.read_string(text)
                if not parser.has_section("mypy"):
                    if name == "setup.cfg":
                        continue
                    return "", f"{name} is missing its [mypy] section"
                options = parser["mypy"]
                overrides = [
                    parser[section] for section in parser.sections() if section.startswith("mypy-")
                ]
        except (OSError, ValueError, configparser.Error):
            return "", f"cannot verify mypy configuration in {name}"
        if options.get("plugins"):
            return "", "Windows mypy cannot use checkout-configured plugins"
        if options.get("python_executable") or options.get("python-executable"):
            return "", "Windows mypy requires its staged Python interpreter"
        if any(_hides_dependency_types(section) for section in (options, *overrides)):
            return "", (
                "Windows mypy cannot verify dependency type coverage while import errors "
                "are suppressed"
            )
        return str(path), None
    return "", None


def parse_output(text: str, root: str) -> tuple[list[dict[str, Any]], int | None, str | None]:
    """Return findings, the number of source files checked, and a reason none is known."""
    findings: list[dict[str, Any]] = []
    checked: int | None = None
    known = False
    blocked = False
    for line in text.splitlines():
        if (m := _SUCCESS.match(line)) is not None:
            checked, known = int(m.group(1)), True
        elif (m := _FAILED.match(line)) is not None:
            checked, known = int(m.group(3)), True
        elif _BLOCKED.match(line):
            known, blocked = True, True
        elif (m := _DIAGNOSTIC.match(line)) is not None and m.group("level") != "note":
            message, code = m.group("msg"), None
            if (c := _CODE.match(message)) is not None:
                message, code = c.group("msg"), c.group("code")
            path = _bundle.locate(m.group("file"), root) or "<outside-repository>"
            findings.append(
                _bundle.finding(
                    code or "mypy-error",
                    _LEVELS[m.group("level")],
                    path,
                    message,
                    line=int(m.group("line")),
                    diagnostic=code,
                )
            )
    if not known:
        raise CheckError("mypy printed no recognizable summary line; its output is not trusted")
    if blocked:
        return findings, None, "mypy stopped early: errors prevented further checking"
    return findings, checked, None


def run(config: dict[str, Any]) -> Result:
    paths = [_bundle.safe_relative(p) for p in _bundle.option_paths(config, "paths")]
    root = os.getcwd()
    windows_options: list[str] = []
    windows_staged = os.environ.get("SARASEC_WINDOWS_MYPY") == "1"
    if windows_staged:
        config_file, problem = windows_config(Path(root))
        if problem is not None:
            return Result(unit="modules", detail=problem)
        mypy = [sys.executable, "-I", "-B", "-X", "utf8", "-m", "mypy"]
        windows_options = [
            "--config-file",
            config_file,
            "--python-executable",
            sys.executable,
            "--no-site-packages",
            "--no-incremental",
            "--verbose",
        ]
    else:
        mypy = ["mypy"]
    version = _bundle.run_tool([*mypy, "--version"], timeout=30)
    match = re.match(r"mypy (\S+)", version.stdout.decode("utf-8", "replace"))
    if version.returncode != 0 or match is None:
        raise CheckError(
            f"cannot determine the mypy version (exit {version.returncode}): "
            + _bundle.tail(version.stderr, 120)
        )

    # Windows assigns a disposable profile to each command and the host removes it
    # after the job exits. The restricted child may be unable to remove cache entries.
    cache_context = (
        contextlib.nullcontext(str(Path(os.environ["TEMP"]) / "mypy-cache"))
        if windows_staged
        else tempfile.TemporaryDirectory(prefix="mypy-cache-")
    )
    with cache_context as cache:
        proc = _bundle.run_tool(
            [
                *mypy,
                *windows_options,
                "--show-column-numbers",
                "--show-error-codes",
                "--no-pretty",
                "--no-color-output",
                "--cache-dir",
                cache,
                "--",
                *paths,
            ],
            max_stderr=_bundle.MAX_TOOL_OUTPUT_BYTES
            if windows_staged
            else _bundle.MAX_TOOL_STDERR_BYTES,
        )
    text = proc.stdout.decode("utf-8", "replace")
    versions = {"mypy": match.group(1)}
    if proc.returncode == 2 and _MISSING_TARGET in (proc.stdout + b"\n" + proc.stderr).splitlines():
        return Result(
            analyzed=0,
            detail="not configured: mypy has no files to check; set paths or files in its config",
            tool_version=match.group(1),
            versions=versions,
        )
    if proc.returncode not in (0, 1, 2):
        raise CheckError(f"mypy failed (exit {proc.returncode}): " + _bundle.tail(proc.stderr))
    findings, checked, reason = parse_output(text, root)
    if windows_staged and checked:
        if any(item["rule_id"] in _IMPORT_ERRORS for item in findings):
            reason = "Windows mypy could not resolve dependency types in the staged checkout"
        else:
            sources = windows_analyzed_sources(Path(root), proc.stderr, checked)
            reason = (
                _UNVERIFIED_SOURCES if sources is None else windows_source_coverage_problem(sources)
            )
        if reason:
            checked = 0
    parts = [reason or f"{checked} source files checked"]
    note = config_note(Path(root))
    if note:
        parts.append(note)
    return Result(
        findings=findings,
        analyzed=checked or 0,
        unit="modules",
        detail="; ".join(parts),
        tool_version=match.group(1),
        versions=versions,
    )


if __name__ == "__main__":
    sys.exit(_bundle.main(run))
