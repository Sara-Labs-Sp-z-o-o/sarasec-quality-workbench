"""The plugins the end-to-end conformance suite runs, and the synthetic tools behind them.

Two subjects take the same host paths: the first-party default bundle (check ``ruff``) and the
independently packaged ``runnable_plugin()`` fixture. Neither gets a privileged route, so a
scenario written once against :class:`Subject` must hold for both.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml

from sarasec.plugins import conformance

ROOT = Path(__file__).resolve().parents[2]

# (rule, repository-relative path, line)
Found = tuple[str, str, int]


@dataclass(frozen=True)
class Subject:
    name: str
    plugin_id: str
    check_id: str
    alias: str
    tool: str
    source: Path
    version: str  # the tool version the fake reports

    @property
    def check(self) -> str:
        return f"{self.plugin_id}/{self.check_id}"

    def tool_script(
        self,
        files: int,
        findings: Sequence[Found] = (),
        *,
        version: str | None = None,
        leak_port: int | None = None,
    ) -> str:
        """The fake tool. With ``leak_port`` it first tries to reach 127.0.0.1 on that port and
        reports the attempt as an extra finding if the connection succeeds."""
        raise NotImplementedError

    def copy(
        self, dest: Path, *, plugin_version: str | None = None, min_minor: int | None = None
    ) -> Path:
        """A private copy of the package, optionally with another version or host API range."""
        shutil.copytree(self.source, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        path = dest / "sarasec-plugin.yaml"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if plugin_version is not None:
            data["plugin_version"] = plugin_version
        if min_minor is not None:
            data["host_api"]["min_minor"] = min_minor
        path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        return dest


def _with_leak(findings: Sequence[Found], leak_port: int | None) -> tuple[list[Found], str]:
    """The findings, plus a prelude that adds a NET1 finding when the loopback is reachable."""
    prelude = "\nREACHED = False\n"
    if leak_port is not None:
        prelude = f"""
import socket
try:
    socket.create_connection(("127.0.0.1", {leak_port}), timeout=2).close()
    REACHED = True
except OSError:
    REACHED = False
"""
    return list(findings), prelude


class _Ruff(Subject):
    def tool_script(
        self,
        files: int,
        findings: Sequence[Found] = (),
        *,
        version: str | None = None,
        leak_port: int | None = None,
    ) -> str:
        listed, prelude = _with_leak(findings, leak_port)
        data = json.dumps({"files": files, "findings": listed})
        return f"""
import json, os
{prelude}
data = json.loads({data!r})
if REACHED:
    data["findings"].append(["NET1", "a.py", 1])
args = sys.argv[1:]
if args == ["--version"]:
    print("ruff {version or self.version}")
elif "--show-files" in args:
    for i in range(data["files"]):
        print(f"/x/f{{i}}.py")
elif "--output-format" in args:
    print(json.dumps([
        {{"code": rule, "message": "problem " + rule, "filename": os.getcwd() + "/" + path,
          "location": {{"row": line}}}}
        for rule, path, line in data["findings"]
    ]))
else:
    sys.exit(9)
"""


class _Synthlint(Subject):
    def tool_script(
        self,
        files: int,
        findings: Sequence[Found] = (),
        *,
        version: str | None = None,
        leak_port: int | None = None,
    ) -> str:
        listed, prelude = _with_leak(findings, leak_port)
        data = json.dumps(
            {
                "files": files,
                "findings": [
                    {"rule": r, "path": p, "line": n, "message": "problem " + r}
                    for r, p, n in listed
                ],
            }
        )
        return f"""
{prelude}
args = sys.argv[1:]
if args == ["--version"]:
    print("synthlint {version or self.version}")
elif args[:1] == ["scan"]:
    import json
    report = json.loads({data!r})
    if REACHED:
        report["findings"].append({{"rule": "NET1", "path": "a.py", "line": 1, "message": "m"}})
    print(json.dumps(report))
else:
    sys.exit(9)
"""


class _Trufflehog(Subject):
    def tool_script(
        self,
        files: int,
        findings: Sequence[Found] = (),
        *,
        version: str | None = None,
        leak_port: int | None = None,
    ) -> str:
        listed, prelude = _with_leak(findings, leak_port)
        hits = [
            json.dumps(
                {
                    "DetectorName": rule,
                    "Verified": False,
                    "SourceMetadata": {"Data": {"Filesystem": {"file": path, "line": line}}},
                }
            )
            for rule, path, line in listed
        ]
        net = json.dumps(
            {
                "DetectorName": "NET1",
                "Verified": False,
                "SourceMetadata": {"Data": {"Filesystem": {"file": "a.py", "line": 1}}},
            }
        )
        return f"""
{prelude}
args = sys.argv[1:]
if args == ["--version"]:
    print("trufflehog {version or self.version}", file=sys.stderr)
elif args[:1] == ["filesystem"]:
    for hit in {hits!r}:
        print(hit)
    if REACHED:
        print({net!r})
    print('{{"msg": "finished scanning", "chunks": {files}}}', file=sys.stderr)
else:
    sys.exit(9)
"""


BUNDLE = _Ruff(
    name="bundle",
    plugin_id="org.sarasec.quality",
    check_id="ruff",
    alias="quality.ruff",
    tool="ruff",
    source=ROOT / "src" / "sarasec" / "bundle" / "quality",
    version="0.1.0",
)
INDEPENDENT = _Synthlint(
    name="independent",
    plugin_id="org.example.synthlint",
    check_id="lint",
    alias="quality.performance_budget",
    tool="synthlint",
    source=conformance.runnable_plugin(),
    version="2.0.0",
)
SECURITY = _Trufflehog(
    name="security-bundle",
    plugin_id="org.sarasec.security",
    check_id="secrets",
    alias="security.secrets",
    tool="trufflehog",
    source=ROOT / "src" / "sarasec" / "bundle" / "security",
    version="3.99.8",
)
SUBJECTS = (BUNDLE, SECURITY, INDEPENDENT)
