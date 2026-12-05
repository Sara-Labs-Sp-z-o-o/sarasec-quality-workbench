"""Run a registered plugin check through the host's bounded runner (host API 1.1).

Protocol version 1. The host runs ``python3 <package>/<entrypoint.script>`` with the target
checkout as the working directory, no stdin, a scrubbed environment and the sandbox of
:mod:`sarasec.core.executor` (no writes outside a private workspace, no network, no Unix
sockets where the platform filter exists). A check with a network grant still has no network of
its own: it reaches the granted hosts only through the host's egress broker, an HTTP proxy named
by ``SARASEC_EGRESS_PROXY`` (see :mod:`sarasec.core.egress`). The request travels in the
environment:

* ``SARASEC_PROTOCOL``: ``1``
* ``SARASEC_CHECK_ID``: the package-local check id
* ``SARASEC_CHECK_CONFIG``: the validated effective settings as canonical JSON

The script must print exactly one JSON object on stdout and exit 0 (see :class:`PluginOutput`).
Everything it prints is untrusted data: it is size-bounded, strictly validated, normalized and
redacted by the host, and is never interpreted as instructions. Any deviation (non-zero exit,
timeout, oversized or malformed output, unknown fields) makes the check ``error``, never a pass.
"""

from __future__ import annotations

import dataclasses
import json
import re
import shutil
import stat
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from sarasec.config.loader import canonical_json
from sarasec.config.schema import Manifest
from sarasec.core.adapter import Adapter, AdapterContext, AdapterResult
from sarasec.core.executor import (
    CommandSpec,
    ExecStatus,
    find_windows_scanner,
    require_platform_sandbox,
    run_command,
)
from sarasec.core.modules import Mode
from sarasec.core.netgrant import GRANT_VARIABLE, NetworkGrant, network_grant
from sarasec.core.planner import Plan, PlanStatus
from sarasec.core.text import safe_text
from sarasec.core.winstage import WindowsBundleCheck, outside_tool_config
from sarasec.findings.models import Confidence, Coverage, RawFinding, Severity
from sarasec.findings.redaction import redact
from sarasec.plugins.config import CheckConfigError, effective_check_config
from sarasec.plugins.descriptor import CheckKind
from sarasec.plugins.package import PackageError, copy_package, package_digest
from sarasec.plugins.registry import PluginRegistry, RegisteredCheck
from sarasec.plugins.windows import windows_bundle_supported

PROTOCOL_VERSION = 1
_HEAD_BOUND_CHECKS = {
    "org.sarasec.quality/test_history": ("JUnit history", "junit-history-revision"),
    "org.sarasec.quality/changed_coverage": (
        "Changed-line coverage",
        "changed-line-scope-revision",
    ),
}
MAX_FINDINGS = 1000
MAX_CONFIG_BYTES = 64 * 1024
_STDERR_EXCERPT = 200
_MAX_STDERR_FOR_EXCERPT = 8 * 1024

_Str = Annotated[str, StringConstraints(max_length=2000)]
_Rule = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:/-]{1,128}$")]
_Category = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,63}$")]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# Integers are strict: JSON true/false and numeric strings must not pass for counts.


class PluginSpan(_Strict):
    line_start: Annotated[int, Field(strict=True, ge=1, le=2**31)]
    line_end: Annotated[int, Field(strict=True, ge=1, le=2**31)] | None = None


class PluginFinding(_Strict):
    """One finding as a plugin may report it.

    Plugins cannot set ``verification_status``, a baseline relation or anything about policy:
    those belong to the host.
    """

    rule_id: _Rule
    category: _Category
    severity: Severity
    confidence: Confidence
    path: Annotated[str, StringConstraints(min_length=1, max_length=512)]
    message: _Str
    span: PluginSpan | None = None
    symbol: Annotated[str, StringConstraints(max_length=256)] | None = None
    context: _Str | None = None
    evidence: _Str | None = None
    remediation_guidance: _Str | None = None
    source_diagnostic_id: Annotated[str, StringConstraints(max_length=128)] | None = None


class PluginCoverage(_Strict):
    analyzed: Annotated[int, Field(strict=True, ge=0, le=2**31)]
    unit: Annotated[str, StringConstraints(min_length=1, max_length=32)] = "files"
    detail: Annotated[str, StringConstraints(max_length=200)] | None = None


class PluginOutput(_Strict):
    protocol: Annotated[int, Field(strict=True, ge=PROTOCOL_VERSION, le=PROTOCOL_VERSION)]
    check: Annotated[str, StringConstraints(max_length=64)]
    findings: Annotated[tuple[PluginFinding, ...], Field(max_length=MAX_FINDINGS)]
    coverage: PluginCoverage
    tool_version: Annotated[str, StringConstraints(max_length=64)] | None = None
    scanner_versions: dict[
        Annotated[str, StringConstraints(max_length=64)],
        Annotated[str, StringConstraints(max_length=64)],
    ] = Field(default_factory=dict, max_length=16)


def _failure(message: str) -> AdapterResult:
    return AdapterResult(errors=(message,))


def parse_output(stdout: bytes, local_check_id: str) -> PluginOutput | str:
    """Validate a plugin's stdout. Returns the output, or a reason it was rejected."""
    try:
        text = stdout.decode("utf-8")
        raw = json.loads(text)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return "plugin output is not a single valid JSON document"
    if not isinstance(raw, dict):
        return "plugin output must be a JSON object"
    try:
        output = PluginOutput.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"]) or "<root>"
        count = len(exc.errors())
        return f"plugin output rejected ({count} problem(s)); first: {where}: {first['msg']}"
    if output.check != local_check_id:
        return (
            f"plugin output is for check {safe_text(output.check)!r}, expected {local_check_id!r}"
        )
    return output


class PluginCheckAdapter:
    """Adapter for one registered plugin check. Built from the registry, never from the target."""

    def __init__(
        self,
        key: str,
        registered: RegisteredCheck,
        config_json: str,
        grant: NetworkGrant | None = None,
    ) -> None:
        self.key = key
        self.registered = registered
        self.config_json = config_json
        self.grant = grant
        self.capability_version = str(PROTOCOL_VERSION)
        self.advisory = registered.check.kind is CheckKind.ADVISORY

    def run(self, ctx: AdapterContext) -> AdapterResult:
        plugin, check = self.registered.plugin, self.registered.check
        entry = check.entrypoint
        if entry is None:
            return _failure("check declares no entrypoint")
        if len(self.config_json.encode("utf-8")) > MAX_CONFIG_BYTES:
            return _failure(f"check configuration exceeds {MAX_CONFIG_BYTES} bytes")

        # Run from a private copy that is verified after it was made. The digest ignores
        # bytecode caches, so the copy leaves them out; what executes is then exactly the
        # reviewed contents, with no window between verification and use.
        with tempfile.TemporaryDirectory(prefix="sarasec-plugin-") as tmp:
            root = Path(tmp).resolve() / "package"
            try:
                copy_package(Path(plugin.source), root)
                current = package_digest(root)
            except PackageError as exc:
                return _failure(f"plugin package cannot be verified: {safe_text(str(exc))}")
            if current != plugin.digest:
                return _failure("plugin package changed since registration; review and re-register")
            script = (root / entry.script).resolve()
            try:
                script.relative_to(root)
                mode = script.lstat().st_mode
            except (ValueError, OSError):
                return _failure("entrypoint script is missing or outside the package")
            if not stat.S_ISREG(mode):
                return _failure("entrypoint script is not a regular file")
            windows_check = None
            if (
                sys.platform == "win32"
                and ctx.policy.sandbox
                and windows_bundle_supported(
                    self.registered, current, network=self.grant is not None
                )
            ):
                if problem := outside_tool_config(ctx.repo_path, check.id):
                    return AdapterResult(incomplete_reason=problem)
                windows_check = WindowsBundleCheck(root, script.relative_to(root), check.id)
            return self._execute(ctx, script, windows_check)

    def _execute(
        self, ctx: AdapterContext, script: Path, windows_check: WindowsBundleCheck | None
    ) -> AdapterResult:
        check = self.registered.check
        entry = check.entrypoint
        assert entry is not None

        require_platform_sandbox(ctx.policy, windows_bundle=windows_check is not None)
        for tool in check.tools:
            if (
                windows_check is not None
                and windows_check.check_id == "mypy"
                and tool.name == "mypy"
            ):
                continue  # Windows launches the module from staged Python rather than a PATH tool.
            found = (
                find_windows_scanner(tool.name, ctx.policy.search_path, ctx.repo_path)
                if windows_check is not None
                else shutil.which(tool.name, path=ctx.policy.search_path)
            )
            if found is None:
                return AdapterResult(
                    incomplete_reason=f"required tool not found: {safe_text(tool.name)}"
                )

        policy = dataclasses.replace(
            ctx.policy, allowed_binaries=ctx.policy.allowed_binaries | {entry.interpreter}
        )
        env = {
            "SARASEC_PROTOCOL": str(PROTOCOL_VERSION),
            "SARASEC_CHECK_ID": check.id,
            "SARASEC_CHECK_CONFIG": self.config_json,
        }
        expected_head = None
        binding = _HEAD_BOUND_CHECKS.get(self.registered.check_id)
        if binding is not None and (ctx.head_sha is not None or ctx.entry.mode == Mode.GATE.value):
            expected_head = ctx.head_sha or ""
            if not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", expected_head):
                return AdapterResult(
                    incomplete_reason=f"{binding[0]} requires a full lowercase head commit ID"
                )
            env["SARASEC_RUN_HEAD_SHA"] = expected_head
        if self.grant is not None:
            env[GRANT_VARIABLE] = self.grant.to_json()
        spec = CommandSpec(
            argv=(entry.interpreter, str(script)),
            cwd=ctx.repo_path,
            timeout_s=float(check.resources.timeout_s),
            max_output_bytes=check.resources.max_output_bytes,
            cpu_seconds=check.resources.cpu_seconds,
            egress=self.grant,  # only with a manifest grant; see core.netgrant and core.egress
            extra_env=env,
            windows_bundle_check=windows_check,
        )
        result = run_command(spec, policy, ctx.cancel)
        if result.status is ExecStatus.CANCELLED:
            return _failure("cancelled")
        if result.status is ExecStatus.TIMEOUT:
            return _failure(f"plugin check timed out after {check.resources.timeout_s}s")
        if result.status is ExecStatus.OUTPUT_LIMIT:
            return _failure(
                f"plugin output exceeded {check.resources.max_output_bytes} bytes; rejected"
            )
        if result.status is ExecStatus.FAILED_TO_START:
            return _failure(f"plugin check failed to start: {safe_text(result.detail or '')}")
        if result.exit_code != 0:
            if len(result.stderr) > _MAX_STDERR_FOR_EXCERPT:
                return _failure(
                    f"plugin check exited with status {result.exit_code}: "
                    "stderr exceeded the diagnostic limit"
                )
            stderr = redact(result.stderr.decode("utf-8", "replace"), max_len=None)
            excerpt = safe_text(stderr[-_STDERR_EXCERPT:])
            return _failure(
                f"plugin check exited with status {result.exit_code}: {excerpt}".strip()
            )

        parsed = parse_output(result.stdout, check.id)
        if isinstance(parsed, str):
            return _failure(parsed)
        reasons = []
        if (
            binding is not None
            and expected_head is not None
            and parsed.coverage.analyzed > 0
            and parsed.scanner_versions.get(binding[1]) != expected_head
        ):
            reasons.append(f"{binding[0]} did not report the run head. Upgrade the quality bundle.")
        if len(parsed.findings) >= MAX_FINDINGS:
            reasons.append(
                f"finding limit of {MAX_FINDINGS} reached; findings beyond it may be missing"
            )
        gaps = result.egress.gaps() if result.egress is not None else None
        if gaps:  # traffic the host refused or cut: whatever the plugin says, it is incomplete
            reasons.append(gaps)
            if parsed.coverage.detail:  # keep the plugin's own explanation next to the host's
                reasons.append(f"plugin: {parsed.coverage.detail}")
        return AdapterResult(
            findings=tuple(RawFinding(**f.model_dump()) for f in parsed.findings),
            incomplete_reason="; ".join(reasons) or None,
            coverage=Coverage(
                analyzed=parsed.coverage.analyzed,
                unit=parsed.coverage.unit,
                detail=parsed.coverage.detail,
            ),
            tool_version=parsed.tool_version,
            scanner_versions=dict(parsed.scanner_versions),
            sandbox=result.sandbox,
        )


def plugin_adapters(plan: Plan, manifest: Manifest, registry: PluginRegistry) -> dict[str, Adapter]:
    """Adapters for every plugin check the plan marked runnable, keyed by plan entry key.

    The settings are re-validated and must reproduce the digest recorded in the plan, so the
    configuration that runs is exactly the one that was planned.
    """
    adapters: dict[str, Adapter] = {}
    for entry in plan.entries:
        if entry.plugin is None or entry.status is not PlanStatus.PLANNED:
            continue
        registered = registry.check(entry.plugin.check_id)
        if registered is None or registered.plugin.digest != entry.plugin.package_digest:
            continue  # the runner reports a planned entry without an adapter as incomplete
        owner = entry.plugin.check_id
        cfg = manifest.plugin_checks.get(owner)
        try:
            config = effective_check_config(
                owner, registered.check, dict(cfg.settings) if cfg else {}
            )
        except CheckConfigError:
            continue
        if config.digest != entry.plugin.config_digest:
            continue
        grant: NetworkGrant | None = None
        if registered.check.permissions.network:
            decided = network_grant(manifest, pull_request=plan.context.value == "pull_request")
            if isinstance(decided, str):
                continue  # the plan blocked it; never run a network check without a grant
            grant = decided
        adapters[entry.key] = PluginCheckAdapter(
            entry.key, registered, canonical_json(config.values), grant
        )
    return adapters


def merged_adapters(
    base: Mapping[str, Adapter], plan: Plan, manifest: Manifest, registry: PluginRegistry
) -> dict[str, Adapter]:
    """Built-in adapters plus plugin adapters.

    The plan decides which entries are plugin checks (a plugin takes over a built-in key only
    through a registered alias), so a plugin adapter replaces the built-in one for exactly
    those entries.
    """
    return {**base, **plugin_adapters(plan, manifest, registry)}
