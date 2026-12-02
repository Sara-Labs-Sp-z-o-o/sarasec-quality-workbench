"""`sarasec` command line interface."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from contextlib import ExitStack
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from sarasec import __version__
from sarasec.baseline import MAX_DIFF_BYTES, MAX_RENAME_BYTES, LineMap, parse_diff, parse_renames
from sarasec.baseline.load import BaselineError, check_target, load_baseline_file, verified
from sarasec.cli.assist import assist_app
from sarasec.cli.github_feedback import publish_annotations
from sarasec.cli.plugins import plugins_app
from sarasec.cli.signals import signals_app
from sarasec.cli.state import state_app
from sarasec.cli.sync import sync_app
from sarasec.config.loader import ConfigError, LoadedManifest, load_manifest
from sarasec.core.adapter import default_adapters
from sarasec.core.executor import CommandPolicy
from sarasec.core.module_config import ModuleConfiguration
from sarasec.core.modules import MODULES
from sarasec.core.planner import Context, PlanError, PlanStatus, build_plan
from sarasec.core.runner import execute_plan
from sarasec.core.store import Store, StoreError
from sarasec.core.text import safe_text, tab_row
from sarasec.findings.export import ExportError, ExportFormat, export, summary_markdown
from sarasec.findings.models import BaselineRelation, RunRecord
from sarasec.findings.query import FindingQuery
from sarasec.findings.redaction import redact
from sarasec.plugins.adapter import merged_adapters
from sarasec.plugins.registry import PluginRegistry, RegistryError, load_registry
from sarasec.policy import evaluate, exit_code

EXIT_INVALID_CONFIG = 3

app = typer.Typer(
    name="sarasec",
    help="SaraSec Quality Workbench: deterministic verification of AI-assisted code.",
    no_args_is_help=True,
    add_completion=False,
)
targets_app = typer.Typer(help="Manage registered targets.", no_args_is_help=True)
config_app = typer.Typer(help="Inspect and validate target configuration.", no_args_is_help=True)
coverage_app = typer.Typer(help="Prepare coverage inputs.", no_args_is_help=True)
app.add_typer(targets_app, name="targets")
app.add_typer(config_app, name="config")
app.add_typer(coverage_app, name="coverage")
findings_app = typer.Typer(help="Inspect findings in stored reports.", no_args_is_help=True)
app.add_typer(findings_app, name="findings")
app.add_typer(plugins_app, name="plugins")
app.add_typer(signals_app, name="signals")
app.add_typer(state_app, name="state")
app.add_typer(assist_app, name="assist")
app.add_typer(sync_app, name="sync")

ManifestOpt = Annotated[Path | None, typer.Option("--manifest", help="Path to a manifest file.")]
TargetOpt = Annotated[str | None, typer.Option("--target", help="Registered target id.")]


def _fail(message: str, problems: tuple[str, ...] = ()) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    for problem in problems:
        typer.echo(f"  - {problem}", err=True)
    return typer.Exit(EXIT_INVALID_CONFIG)


def _registry(store: Store) -> PluginRegistry:
    try:
        return load_registry(store)
    except RegistryError as exc:
        raise _fail(str(exc), exc.problems) from exc


def _resolve(
    target: str | None,
    manifest: Path | None,
    context: Context = Context.LOCAL,
    registry: PluginRegistry | None = None,
) -> LoadedManifest:
    if (target is None) == (manifest is None):
        raise _fail("provide exactly one of --target or --manifest")
    try:
        if manifest is not None:
            return load_manifest(manifest)
        assert target is not None
        return ModuleConfiguration(Store(), target, registry, context).load().effective
    except ConfigError as exc:
        raise _fail(str(exc), exc.problems) from exc
    except RegistryError as exc:
        raise _fail(str(exc), exc.problems) from exc
    except StoreError as exc:
        raise _fail(str(exc)) from exc


@app.callback()
def _root() -> None:
    pass


@app.command()
def version() -> None:
    """Print the installed version."""
    typer.echo(__version__)


@targets_app.command("add")
def targets_add(
    manifest: Annotated[Path, typer.Argument(help="Manifest file to register.")],
) -> None:
    """Validate a manifest and register its target."""
    try:
        loaded = load_manifest(manifest)
        Store().register_target(
            loaded.manifest.target.id,
            loaded.manifest.target.repository,
            loaded.path,
            loaded.digest,
        )
    except ConfigError as exc:
        raise _fail(str(exc), exc.problems) from exc
    except StoreError as exc:
        raise _fail(str(exc)) from exc
    typer.echo(f"registered {loaded.manifest.target.id} ({loaded.digest[:12]})")


@targets_app.command("remove")
def targets_remove(target_id: str) -> None:
    """Unregister a target. The manifest file itself is not touched."""
    if not Store().remove_target(target_id):
        raise _fail(f"unknown target {target_id!r}")
    typer.echo(f"removed {target_id}")


@targets_app.command("list")
def targets_list(
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
) -> None:
    """List registered targets."""
    try:
        rows = Store().list_targets()
    except StoreError as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        typer.echo(json.dumps([r.__dict__ for r in rows], indent=2, sort_keys=True))
        return
    if not rows:
        typer.echo("no targets registered")
        return
    for r in rows:
        typer.echo(tab_row(r.id, r.repository, r.manifest_digest[:12], r.manifest_path))


@config_app.command("validate")
def config_validate(target: TargetOpt = None, manifest: ManifestOpt = None) -> None:
    """Validate a manifest against the strict schema."""
    loaded = _resolve(target, manifest)
    typer.echo(f"ok: {loaded.manifest.target.id} (digest {loaded.digest})")


@config_app.command("modules")
def config_modules() -> None:
    """List every module the workbench knows about."""
    for m in MODULES:
        modes = "/".join(x.value for x in m.allowed_modes)
        net = " network" if m.network_active else ""
        typer.echo(f"{m.key}\tdefault={m.default_mode.value}\tmodes={modes}{net}")


@app.command()
def plan(
    target: TargetOpt = None,
    manifest: ManifestOpt = None,
    profile: Annotated[
        str | None, typer.Option(help="fast, standard, deep or a custom profile.")
    ] = None,
    context: Annotated[Context, typer.Option(help="Execution context.")] = Context.LOCAL,
    dry_run: Annotated[
        bool, typer.Option("--dry-run/--no-dry-run", help="Show the plan without executing.")
    ] = True,
    as_json: Annotated[bool, typer.Option("--json", help="Canonical JSON output.")] = False,
) -> None:
    """Preview planned checks and their registered adapters."""
    if not dry_run:
        raise _fail("Use sarasec run to execute checks. The plan command is a preview.")
    try:
        registry = _registry(Store())
        loaded = _resolve(target, manifest, context, registry)
        result = build_plan(loaded.manifest, loaded.digest, profile, context, registry)
    except (PlanError, StoreError) as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        typer.echo(result.to_json())
        return
    adapters = merged_adapters(default_adapters(), result, loaded.manifest, registry)
    typer.echo(
        f"target {result.target_id}  profile {result.profile}  context {result.context.value}"
    )
    typer.echo(
        f"manifest {result.manifest_digest[:12]}  plan {result.digest[:12]}"
        f"  network {result.network}"
    )
    for e in result.entries:
        note = f"  ({e.reason})" if e.reason else ""
        adapter = ""
        if e.status == PlanStatus.PLANNED:
            adapter = "  adapter registered" if e.key in adapters else "  adapter missing"
        typer.echo(safe_text(f"  {e.key:<28} {e.mode:<9} {e.status.value}{adapter}{note}"))
        if e.network_preview is not None:
            from sarasec.plugins.network_preview import preview_lines

            for line in preview_lines(e.network_preview):
                typer.echo(f"    {safe_text(line)}")


runs_app = typer.Typer(help="Inspect and manage locally stored runs.", no_args_is_help=True)
app.add_typer(runs_app, name="runs")


def default_policy() -> CommandPolicy:
    return CommandPolicy(allowed_binaries=frozenset())


@app.command()
def run(
    target: TargetOpt = None,
    manifest: ManifestOpt = None,
    repo: Annotated[Path, typer.Option("--repo", help="Checkout to analyze (read-only).")] = Path(
        "."
    ),
    profile: Annotated[
        str | None, typer.Option(help="fast, standard, deep or a custom profile.")
    ] = None,
    context: Annotated[Context, typer.Option(help="Execution context.")] = Context.LOCAL,
    head: Annotated[str | None, typer.Option(help="Head revision to record.")] = None,
    base: Annotated[str | None, typer.Option(help="Base revision to record.")] = None,
    baseline: Annotated[
        str | None,
        typer.Option(
            help="Report of the base revision to compare with: an exported JSON file or a run id."
        ),
    ] = None,
    renames: Annotated[
        Path | None,
        typer.Option(help="Output of `git diff --name-status -M BASE HEAD`, to follow renames."),
    ] = None,
    diff: Annotated[
        Path | None,
        typer.Option(
            help="Output of `git diff -U0 -M BASE HEAD`: tells a moved occurrence from a new one."
        ),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Canonical JSON report.")] = False,
) -> None:
    """Execute a plan against a checkout, apply the policy and store the report.

    Exit codes: 0 passed, 1 policy blocked, 2 checks incomplete, 3 invalid configuration or
    setup, 130 cancelled.
    """
    if not repo.is_dir():
        raise _fail(f"--repo is not a directory: {repo}")
    try:
        store = Store()
        registry = _registry(store)
        loaded = _resolve(target, manifest, context, registry)
        base_report, base_source = _load_baseline(store, baseline)
        if base_report is not None:
            check_target(base_report, loaded.manifest.target.id, loaded.manifest.target.repository)
        rename_map = _load_renames(renames)
        line_map = _load_diff(diff)
        if line_map is not None:
            rename_map = {**line_map.renames, **rename_map}
        plan_ = build_plan(loaded.manifest, loaded.digest, profile, context, registry)
        store.recover_interrupted()
        with ExitStack() as leases:

            def on_start(rid: str, ts: str) -> None:
                store.begin_run(rid, plan_.target_id, ts)
                leases.enter_context(store.keep_alive(rid))

            record = execute_plan(
                plan_,
                loaded.manifest,
                repo,
                merged_adapters(default_adapters(), plan_, loaded.manifest, registry),
                policy=default_policy(),
                head_sha=head,
                base_sha=base,
                on_start=on_start,
            )
            record = evaluate(
                record,
                loaded.manifest,
                baseline=base_report,
                baseline_source=base_source,
                renames=rename_map,
                lines=line_map,
            )
            store.save_run(record)
    except (PlanError, StoreError, BaselineError) as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        typer.echo(record.model_dump_json(indent=2))
    else:
        _print_run(record)
    if loaded.manifest.integrations.github_feedback.mode == "on":
        _publish_github_summary(record)
        publish_annotations(record, repo)
    raise typer.Exit(exit_code(record.status))


def _publish_github_summary(record: RunRecord) -> None:
    """Append the CI summary to the job summary GitHub offers. Best effort: the exit code and
    the stored report stay authoritative whether or not this succeeds."""
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(summary_markdown(record) + "\n")
    except (OSError, ExportError) as exc:
        typer.echo(f"warning: could not write the GitHub job summary: {exc}", err=True)


def _load_baseline(store: Store, value: str | None) -> tuple[RunRecord | None, str | None]:
    if value is None:
        return None, None
    path = Path(value)
    if path.is_file():
        return load_baseline_file(path), f"file {path.name}"
    stored = store.get_run(value)
    if stored is None:
        raise BaselineError(f"baseline {value!r} is neither a readable file nor a stored run id")
    return verified(stored), f"run {value}"


def _load_diff(path: Path | None, *, strict: bool = False) -> LineMap | None:
    if path is None:
        return None
    try:
        with path.open("rb") as source:
            data = source.read(MAX_DIFF_BYTES + 1)
        if len(data) > MAX_DIFF_BYTES:
            raise BaselineError(f"diff is larger than {MAX_DIFF_BYTES} bytes")
        line_map = parse_diff(
            data.decode("utf-8", errors="strict" if strict else "replace"), strict=strict
        )
    except UnicodeDecodeError as exc:
        raise BaselineError("diff is not UTF-8") from exc
    except OSError as exc:
        raise BaselineError(f"cannot read diff: {exc.strerror}: {path}") from exc
    if not line_map.reliable:
        if strict:
            raise BaselineError("diff is invalid; regenerate it with git diff --no-color -U0 -M")
        raise BaselineError(
            f"diff {path} could not be read reliably (a path git quoted or one outside the "
            "repository); regenerate it with `git diff -U0 -M BASE HEAD`"
        )
    return line_map


@coverage_app.command("scope")
def coverage_scope(
    diff: Annotated[Path, typer.Option("--diff", help="Complete zero-context Git diff.")],
    head: Annotated[str | None, typer.Option(help="Full lowercase head commit ID.")] = None,
) -> None:
    """Write changed head-line ranges as a versioned JSON artifact."""
    if head is not None and not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", head):
        raise _fail("--head must be a full lowercase Git commit ID")
    try:
        lines = _load_diff(diff, strict=True)
    except BaselineError as exc:
        raise _fail(safe_text(str(exc))) from exc
    assert lines is not None
    files: dict[str, list[list[int]]] = {}
    for path, hunks in lines.files.items():
        ranges = [[start, start + count - 1] for _, _, start, count in hunks if count]
        if ranges:
            files[path] = ranges
    scope: dict[str, object] = {"schema_version": 1, "files": files}
    if head is not None:
        scope["revision"] = head
    typer.echo(json.dumps(scope, sort_keys=True))


def _load_renames(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    try:
        if path.stat().st_size > MAX_RENAME_BYTES:
            raise BaselineError(f"rename list is larger than {MAX_RENAME_BYTES} bytes")
        return parse_renames(path.read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        raise BaselineError(f"cannot read rename list: {exc.strerror}: {path}") from exc


def _print_run(record: RunRecord) -> None:
    typer.echo(safe_text(f"run {record.run_id}  {record.status.value}  target {record.target_id}"))
    typer.echo(safe_text(f"profile {record.profile}  report {record.report_digest[:12]}"))
    for m in record.modules:
        note = f"  ({m.note})" if m.note else ""
        via = f"  [{m.plugin.plugin_id} {m.plugin.plugin_version}]" if m.plugin else ""
        typer.echo(
            safe_text(f"  {m.key:<28} {m.status.value:<14} findings={len(m.findings)}{via}{note}")
        )
    if record.verdict is not None:
        _print_verdict(record)


def _print_verdict(record: RunRecord) -> None:
    v = record.verdict
    assert v is not None
    counts = " ".join(f"{k}={n}" for k, n in v.counts.items()) or "no findings"
    typer.echo(
        safe_text(
            f"verdict {v.status.value} (exit {v.exit_code})  baseline {v.baseline.state}  {counts}"
        )
    )
    if v.baseline.reason:
        typer.echo(f"  baseline not used: {safe_text(v.baseline.reason)}")
    for b in v.blocking:
        typer.echo(safe_text(f"  BLOCKS {b.module} {b.rule_id} {b.path}: {b.reason}"))
    for line in v.incomplete:
        typer.echo(f"  INCOMPLETE {safe_text(line)}")
    for w in v.waivers:
        if w.state != "applied":
            typer.echo(safe_text(f"  waiver {w.id} {w.state} (expires {w.expires})"))


@runs_app.command("list")
def runs_list(target: TargetOpt = None, limit: int = 20) -> None:
    """List stored runs, newest first."""
    try:
        rows = Store().list_runs(target, limit)
    except StoreError as exc:
        raise _fail(str(exc)) from exc
    for run_id, tid, status, started in rows:
        typer.echo(tab_row(run_id, tid, status, started))
    if not rows:
        typer.echo("no runs recorded")


@runs_app.command("show")
def runs_show(
    run_id: str,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Show one stored run."""
    try:
        record = Store().get_run(run_id)
    except StoreError as exc:
        raise _fail(str(exc)) from exc
    if record is None:
        raise _fail(f"unknown run {run_id!r}")
    if as_json:
        typer.echo(record.model_dump_json(indent=2))
    else:
        _print_run(record)


@runs_app.command("prune")
def runs_prune(
    keep: Annotated[
        int, typer.Option(min=0, help="Number of non-running runs to keep per target.")
    ],
    target: TargetOpt = None,
    apply: Annotated[bool, typer.Option("--apply", help="Delete the older local runs.")] = False,
) -> None:
    """Preview retention for local run history. Use --apply to delete older entries."""
    try:
        count = Store().prune_runs(keep, target_id=target, preview=not apply)
    except (OSError, sqlite3.Error, StoreError) as exc:
        raise _fail(safe_text(str(exc))) from exc
    action = "Removed" if apply else "Would remove"
    typer.echo(f"{action} {count} local {'run' if count == 1 else 'runs'}.")


def _stored_finding_text(text: str) -> str:
    return redact(text, 1000, legacy_authorization=True)


@findings_app.command("list")
def findings_list(
    target: TargetOpt = None,
    run_id: Annotated[
        str | None, typer.Option("--run-id", help="Read a specific stored run report.")
    ] = None,
    new_only: Annotated[
        bool, typer.Option("--new-only", help="Include only findings classified as new.")
    ] = False,
    search: Annotated[
        str, typer.Option("--search", help="Search text with optional leading field:value filters.")
    ] = "",
) -> None:
    """List findings from a stored report. --target uses its latest available report."""
    if (target is None) == (run_id is None):
        raise _fail("pass exactly one of --target or --run-id")
    store = Store()
    try:
        record = store.latest_report(target) if target is not None else store.get_run(run_id or "")
    except ValidationError as exc:
        raise _fail("the stored run report is invalid") from exc
    except (OSError, sqlite3.Error, StoreError) as exc:
        raise _fail(safe_text(str(exc))) from exc
    if record is None:
        selection = f"target {target!r}" if target is not None else f"run {run_id!r}"
        raise _fail(safe_text(f"no stored report for {selection}"))

    baseline = record.verdict.baseline.state if record.verdict else "not evaluated"
    typer.echo(
        safe_text(
            f"run {redact(record.run_id, 1000)}  target {redact(record.target_id, 1000)}  "
            f"status {record.status.value}  baseline {redact(baseline, 1000)}"
        )
    )
    query = FindingQuery.parse(search)
    count = 0
    for module in record.modules:
        for finding in module.findings:
            if new_only and finding.baseline_relation is not BaselineRelation.NEW:
                continue
            if not query.matches(module.key, finding, _stored_finding_text):
                continue
            location = _stored_finding_text(finding.path)
            if finding.span is not None:
                location += f":{finding.span.line_start}"
            typer.echo(
                tab_row(
                    finding.baseline_relation.value,
                    finding.severity.value,
                    finding.verification_status.value,
                    _stored_finding_text(module.key),
                    _stored_finding_text(finding.rule_id),
                    location,
                    _stored_finding_text(finding.message),
                )
            )
            count += 1
    if count == 0:
        if query.filters or query.text:
            typer.echo("no findings match the selected filters")
        else:
            typer.echo(
                "no findings classified as new" if new_only else "no findings in this report"
            )


@app.command("export")
def export_run(
    run_id: Annotated[str, typer.Option("--run-id", help="Stored run to export.")],
    fmt: Annotated[ExportFormat, typer.Option("--format", help="Export format.")] = (
        ExportFormat.JSON
    ),
    out: Annotated[
        Path | None, typer.Option("--out", help="File to write; standard output when omitted.")
    ] = None,
    force: Annotated[bool, typer.Option("--force", help="Overwrite an existing file.")] = False,
) -> None:
    """Export a stored run as JSON, Markdown, SARIF or a summary.

    Writes only the file you name, never into a scanned checkout on its own.
    """
    try:
        record = Store().get_run(run_id)
        if record is None:
            raise _fail(f"unknown run {run_id!r}")
        text = export(record, fmt)
    except (StoreError, ExportError) as exc:
        raise _fail(str(exc)) from exc
    if out is None:
        typer.echo(text, nl=not text.endswith("\n"))
        return
    try:
        if out.is_symlink() or (out.exists() and not out.is_file()):
            raise _fail(f"refusing to write to {out}: not a regular file")
        if out.exists() and not force:
            raise _fail(f"{out} exists; pass --force to overwrite it")
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w" if force else "x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except OSError as exc:
        raise _fail(f"cannot write {out}: {exc.strerror}") from exc
    typer.echo(f"wrote {fmt.value} export of {run_id} to {out}")


@app.command()
def tui() -> None:
    """Open the terminal interface."""
    from sarasec.tui.app import WorkbenchApp

    WorkbenchApp().run()
