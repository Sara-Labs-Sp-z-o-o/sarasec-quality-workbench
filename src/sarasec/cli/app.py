"""`sarasec` command line interface."""

from __future__ import annotations

import json
from contextlib import ExitStack
from pathlib import Path
from typing import Annotated

import typer

from sarasec import __version__
from sarasec.cli.plugins import plugins_app
from sarasec.config.loader import ConfigError, LoadedManifest, load_manifest
from sarasec.core.adapter import default_adapters
from sarasec.core.executor import CommandPolicy
from sarasec.core.modules import MODULES
from sarasec.core.planner import Context, PlanError, build_plan
from sarasec.core.runner import execute_plan
from sarasec.core.store import Store, StoreError
from sarasec.core.text import safe_text
from sarasec.findings.models import RunRecord, RunStatus
from sarasec.plugins.adapter import merged_adapters
from sarasec.plugins.registry import PluginRegistry, RegistryError, load_registry

EXIT_OK = 0
EXIT_INVALID_CONFIG = 3

app = typer.Typer(
    name="sarasec",
    help="SaraSec Quality Workbench: deterministic verification of AI-assisted code.",
    no_args_is_help=True,
    add_completion=False,
)
targets_app = typer.Typer(help="Manage registered targets.", no_args_is_help=True)
config_app = typer.Typer(help="Inspect and validate target configuration.", no_args_is_help=True)
app.add_typer(targets_app, name="targets")
app.add_typer(config_app, name="config")
app.add_typer(plugins_app, name="plugins")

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


def _resolve(target: str | None, manifest: Path | None) -> LoadedManifest:
    if (target is None) == (manifest is None):
        raise _fail("provide exactly one of --target or --manifest")
    try:
        if manifest is not None:
            return load_manifest(manifest)
        assert target is not None
        record = Store().get_target(target)
        if record is None:
            raise _fail(f"unknown target {target!r}; register it with `sarasec targets add`")
        return load_manifest(Path(record.manifest_path))
    except ConfigError as exc:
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
        typer.echo(f"{r.id}\t{r.repository}\t{r.manifest_digest[:12]}\t{r.manifest_path}")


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
    """Show which modules would run. Executing a plan is not implemented yet."""
    if not dry_run:
        raise _fail(
            "only --dry-run is supported in this version; scan execution is not implemented"
        )
    loaded = _resolve(target, manifest)
    try:
        result = build_plan(loaded.manifest, loaded.digest, profile, context, _registry(Store()))
    except (PlanError, StoreError) as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        typer.echo(result.to_json())
        return
    typer.echo(
        f"target {result.target_id}  profile {result.profile}  context {result.context.value}"
    )
    typer.echo(
        f"manifest {result.manifest_digest[:12]}  plan {result.digest[:12]}"
        f"  network {result.network}"
    )
    for e in result.entries:
        note = f"  ({e.reason})" if e.reason else ""
        typer.echo(f"  {e.key:<28} {e.mode:<9} {e.status.value}{note}")


runs_app = typer.Typer(help="Inspect stored runs.", no_args_is_help=True)
app.add_typer(runs_app, name="runs")

EXIT_INCOMPLETE = 2
EXIT_CANCELLED = 130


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
    as_json: Annotated[bool, typer.Option("--json", help="Canonical JSON report.")] = False,
) -> None:
    """Execute a plan against a checkout and store the report."""
    loaded = _resolve(target, manifest)
    if not repo.is_dir():
        raise _fail(f"--repo is not a directory: {repo}")
    try:
        store = Store()
        registry = _registry(store)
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
            store.save_run(record)
    except PlanError as exc:
        raise _fail(str(exc)) from exc
    except StoreError as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        typer.echo(record.model_dump_json(indent=2))
    else:
        _print_run(record)
    if record.status is RunStatus.CANCELLED:
        raise typer.Exit(EXIT_CANCELLED)
    if record.status is not RunStatus.PASSED:
        raise typer.Exit(EXIT_INCOMPLETE)


def _print_run(record: RunRecord) -> None:
    typer.echo(f"run {record.run_id}  {record.status.value}  target {record.target_id}")
    typer.echo(f"profile {record.profile}  report {record.report_digest[:12]}")
    for m in record.modules:
        note = f"  ({safe_text(m.reason)})" if m.reason else ""
        via = f"  [{m.plugin.plugin_id} {m.plugin.plugin_version}]" if m.plugin else ""
        typer.echo(f"  {m.key:<28} {m.status.value:<14} findings={len(m.findings)}{via}{note}")


@runs_app.command("list")
def runs_list(target: TargetOpt = None, limit: int = 20) -> None:
    """List stored runs, newest first."""
    try:
        rows = Store().list_runs(target, limit)
    except StoreError as exc:
        raise _fail(str(exc)) from exc
    for run_id, tid, status, started in rows:
        typer.echo(f"{run_id}\t{tid}\t{status}\t{started}")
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


@app.command()
def tui() -> None:
    """Open the terminal interface."""
    from sarasec.tui.app import WorkbenchApp

    WorkbenchApp().run()
