"""Best-effort source annotations for a policy verdict inside GitHub Actions."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path

import typer

from sarasec.core.executor import CommandPolicy, ExecError, find_windows_scanner, resolve_binary
from sarasec.findings.models import RunRecord
from sarasec.findings.normalizer import normalize_path
from sarasec.findings.redaction import redact

_MAX_ANNOTATIONS = 10
_MAX_CANDIDATES = 32
_MAX_FILE_BYTES = 8 * 1024 * 1024
_MAX_EVENT_BYTES = 4 * 1024 * 1024
_OBJECT_ID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
_GITHUB_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def _escape_property(value: str) -> str:
    return value.replace("%", "%25").replace(":", "%3A").replace(",", "%2C")


def _event_matches(revision: str, repository: str) -> bool:
    if revision == os.environ.get("GITHUB_SHA"):
        return True
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if os.environ.get("GITHUB_EVENT_NAME") != "pull_request" or not event_path:
        return False
    try:
        with Path(event_path).open("rb") as event:
            raw = event.read(_MAX_EVENT_BYTES + 1)
        if len(raw) > _MAX_EVENT_BYTES:
            return False
        payload = json.loads(raw)
        return bool(
            payload["repository"]["full_name"].casefold() == repository.casefold()
            and payload["pull_request"]["head"]["sha"] == revision
        )
    except (OSError, ValueError, RecursionError, KeyError, TypeError, AttributeError):
        return False


def _git_reader(repo: Path, revision: str) -> Callable[..., bytes] | None:
    search_path = os.pathsep.join(
        entry
        for entry in os.environ.get("PATH", os.defpath).split(os.pathsep)
        if Path(entry).is_absolute()
    )
    binary: Path | str | None
    if os.name == "nt":
        binary = find_windows_scanner("git", search_path, repo)
        if binary is None:
            return None
    else:
        policy = CommandPolicy(allowed_binaries=frozenset({"git"}), search_path=search_path)
        binary = resolve_binary("git", policy, repo)
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(
        GIT_NO_LAZY_FETCH="1",
        GIT_ALLOW_PROTOCOL="",
        GIT_TERMINAL_PROMPT="0",
        GIT_TRACE2="0",
        GIT_TRACE2_EVENT="0",
        GIT_TRACE2_PERF="0",
    )
    prefix = (
        str(binary),
        "--no-pager",
        "--no-optional-locks",
        "--no-replace-objects",
        "--literal-pathspecs",
        "-C",
        str(repo),
    )

    def git(*args: str) -> bytes:
        return subprocess.check_output(
            [*prefix, *args],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            env=env,
        )

    version = re.match(rb"git version (\d+)\.(\d+)", git("version"))
    if version is None or (int(version[1]), int(version[2])) < (2, 46):
        return None
    root = Path(os.fsdecode(git("rev-parse", "--show-toplevel").rstrip(b"\r\n")))
    if root.resolve() != repo or git("rev-parse", "--verify", "HEAD").strip() != revision.encode():
        return None
    return git


def _source_lines(repo: Path, revision: str, path: str, git: Callable[..., bytes]) -> int | None:
    if (
        len(path) > 512
        or not path.isprintable()
        or normalize_path(path) != path
        or redact(path, None) != path
    ):
        return None
    candidate = repo / path
    try:
        if candidate.resolve(strict=True) != candidate or not candidate.is_file():
            return None
        row = git("ls-tree", "-z", revision, "--", path)
        metadata, separator, name = row.partition(b"\t")
        if not separator or name != os.fsencode(path) + b"\0":
            return None
        mode, kind, object_id = metadata.split()
        if mode not in {b"100644", b"100755"} or kind != b"blob":
            return None
        with candidate.open("rb") as source:
            data = source.read(_MAX_FILE_BYTES + 1)
        if not data or len(data) > _MAX_FILE_BYTES or b"\0" in data:
            return None
        normalized = data.replace(b"\r\n", b"\n")
        algorithm = "sha1" if len(revision) == 40 else "sha256"
        for contents in (data, normalized):
            digest = hashlib.new(algorithm, usedforsecurity=False)
            digest.update(f"blob {len(contents)}\0".encode("ascii"))
            digest.update(contents)
            if digest.hexdigest().encode("ascii") == object_id:
                return contents.count(b"\n") + int(not contents.endswith(b"\n"))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return None
    return None


def _annotations(
    record: RunRecord, repo: Path, repository: str, revision: str, git: Callable[..., bytes]
) -> Iterator[str]:
    if record.verdict is None:
        return
    findings = {
        (module.key, finding.finding_id, finding.fingerprint): finding
        for module in record.modules
        if module.mode == "gate"
        for finding in module.findings
    }
    emitted: set[tuple[str, int, int]] = set()
    files: dict[str, int | None] = {}
    for blocker in record.verdict.blocking:
        finding = findings.get((blocker.module, blocker.finding_id, blocker.fingerprint))
        if (
            finding is None
            or finding.span is None
            or not finding.provenance
            or not all(item.get("path_preserved") is True for item in finding.provenance)
        ):
            continue
        if finding.path not in files:
            if len(files) == _MAX_CANDIDATES:
                continue
            files[finding.path] = _source_lines(repo, revision, finding.path, git)
        line_count = files[finding.path]
        if line_count is None:
            continue
        start = finding.span.line_start
        end = finding.span.line_end or start
        location = finding.path, start, end
        if not start <= end <= line_count or location in emitted:
            continue
        emitted.add(location)
        filename = _escape_property(finding.path)
        yield (
            f"::error file={filename},repo={repository},line={start},endLine={end},"
            "title=SaraSec policy finding::A SaraSec check found a policy blocker here. "
            "See the run summary for details."
        )
        if len(emitted) == _MAX_ANNOTATIONS:
            break


def publish_annotations(record: RunRecord, checkout: Path) -> None:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    workspace = os.environ.get("GITHUB_WORKSPACE")
    revision = record.head_sha
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or not workspace
        or not _GITHUB_REPOSITORY.fullmatch(repository)
        or repository.casefold() != record.repository.casefold()
        or not revision
        or not _OBJECT_ID.fullmatch(revision)
        or not record.verdict
        or not record.verdict.blocking
        or not _event_matches(revision, repository)
    ):
        return
    try:
        root = checkout.resolve(strict=True)
        if not root.is_relative_to(Path(workspace).resolve(strict=True)):
            return
        git = _git_reader(root, revision)
        if git is None:
            return
        for annotation in _annotations(record, root, repository, revision, git):
            typer.echo(annotation, err=True)
    except (OSError, RuntimeError, ExecError, subprocess.SubprocessError):
        # The stored verdict and command exit code remain authoritative.
        return
