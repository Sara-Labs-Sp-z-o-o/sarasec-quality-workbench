"""Adapter contract. Adapters are replaceable; output never becomes instructions."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from sarasec.config.schema import Manifest
from sarasec.core.executor import CommandPolicy, CommandSpec, ExecResult, run_command
from sarasec.core.planner import PlanEntry
from sarasec.findings.models import Coverage, RawFinding, SandboxProvenance


@dataclass(frozen=True)
class AdapterContext:
    manifest: Manifest
    repo_path: Path
    entry: PlanEntry
    cancel: threading.Event
    policy: CommandPolicy
    head_sha: str | None = None

    def run(
        self, argv: tuple[str, ...], *, timeout_s: float = 120.0, max_output_bytes: int = 1_000_000
    ) -> ExecResult:
        return run_command(
            CommandSpec(argv, self.repo_path, timeout_s, max_output_bytes), self.policy, self.cancel
        )


@dataclass(frozen=True)
class AdapterResult:
    findings: tuple[RawFinding, ...] = ()
    coverage: Coverage | None = None
    tool_version: str | None = None
    errors: tuple[str, ...] = ()
    incomplete_reason: str | None = None
    scanner_versions: dict[str, str] = field(default_factory=dict)
    sandbox: SandboxProvenance | None = None


class Adapter(Protocol):
    key: str
    capability_version: str
    advisory: bool

    def run(self, ctx: AdapterContext) -> AdapterResult: ...


def default_adapters() -> dict[str, Adapter]:
    """Return the adapters available to both the CLI and the terminal UI."""
    return {}
