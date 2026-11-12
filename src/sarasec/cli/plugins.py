"""`sarasec plugins` commands: inspect, pin, register and remove local plugin packages."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml

from sarasec.bundle import BundleError, compute, drift, load_lock
from sarasec.core.store import Store, StoreError
from sarasec.core.text import safe_text
from sarasec.plugins.compat import HOST_API
from sarasec.plugins.config import CheckConfigError, effective_check_config
from sarasec.plugins.descriptor import descriptor_json_schema
from sarasec.plugins.registry import (
    Action,
    PackageInfo,
    RegistryError,
    inspect_package,
    load_registry,
    register_package,
    unregister,
)

EXIT_INVALID_CONFIG = 3
MAX_SETTINGS_BYTES = 64 * 1024

plugins_app = typer.Typer(
    help="Register and inspect local plugin packages (no plugin code is executed).",
    no_args_is_help=True,
)

bundle_app = typer.Typer(
    help="Register the first-party default bundle shipped with SaraSec (pinned to its lock).",
    no_args_is_help=True,
)
plugins_app.add_typer(bundle_app, name="bundle")

PackageArg = Annotated[Path, typer.Argument(help="Local plugin package directory.")]
JsonOpt = Annotated[bool, typer.Option("--json", help="Machine-readable output.")]


def _echo(text: str = "", *, err: bool = False) -> None:
    """Print one line of human-readable output with untrusted characters neutralised."""
    typer.echo(safe_text(text), err=err)


def _row(*fields: str, note: str = "") -> None:
    """Print one tab-separated row. Each field is sanitised on its own, so the separators the
    command itself writes stay readable while untrusted text cannot smuggle one in."""
    typer.echo("\t".join(safe_text(f) for f in fields) + safe_text(note))


def _fail(message: str, problems: tuple[str, ...] = ()) -> typer.Exit:
    _echo(f"error: {message}", err=True)
    for problem in problems:
        _echo(f"  - {problem}", err=True)
    return typer.Exit(EXIT_INVALID_CONFIG)


def _describe(info: PackageInfo) -> None:
    d = info.descriptor
    _echo(f"{d.plugin_id} {d.plugin_version}  ({d.title})")
    _echo(f"  publisher {d.publisher}  license {d.license}")
    _echo(f"  host API {d.host_api} (host {HOST_API})  digest {info.digest}")
    for c in d.checks:
        modes = "/".join(m.value for m in c.modes)
        requests = [p for p, on in c.permissions.model_dump().items() if on]
        line = f"  - {d.check_id(c)}  {c.kind.value}  modes={modes}  default={c.default_mode}"
        if requests:
            line += f"  requests={','.join(requests)} (not granted by registration)"
        if c.aliases:
            line += f"  aliases={','.join(c.aliases)}"
        _echo(line)


@plugins_app.command("digest")
def plugins_digest(path: PackageArg) -> None:
    """Print the content digest to review and pin for a package."""
    try:
        info = inspect_package(path)
    except RegistryError as exc:
        raise _fail(str(exc), exc.problems) from exc
    typer.echo(info.digest)


@plugins_app.command("validate")
def plugins_validate(path: PackageArg) -> None:
    """Validate a package's descriptor and host API compatibility without registering it."""
    try:
        info = inspect_package(path)
    except RegistryError as exc:
        raise _fail(str(exc), exc.problems) from exc
    _describe(info)
    if info.incompatible:
        raise _fail(f"incompatible with this host: {info.incompatible}")
    _echo("ok: descriptor is valid and compatible")


@plugins_app.command("add")
def plugins_add(
    path: PackageArg,
    digest: Annotated[
        str, typer.Option("--digest", help="Reviewed content digest (see `plugins digest`).")
    ],
    upgrade: Annotated[
        bool, typer.Option("--upgrade", help="Replace an existing registration.")
    ] = False,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Validate and show the effect only.")
    ] = False,
) -> None:
    """Register a trusted local plugin package pinned to a reviewed digest."""
    try:
        result = register_package(Store(), path, digest, upgrade=upgrade, dry_run=dry_run)
    except RegistryError as exc:
        raise _fail(str(exc), exc.problems) from exc
    except StoreError as exc:
        raise _fail(str(exc)) from exc
    _describe(result.package)
    d = result.package.descriptor
    change = (
        f"{result.previous_version} -> {d.plugin_version}"
        if result.previous_version
        else d.plugin_version
    )
    for check_id in result.removed_checks:
        _echo(f"  removed check {check_id} (its results become unclassified)")
    for check_id in result.added_checks if result.previous_version else ():
        _echo(f"  added check {check_id}")
    if result.action is Action.UNCHANGED:
        _echo(f"unchanged: {d.plugin_id} {d.plugin_version} is already registered")
    elif dry_run:
        _echo(f"dry run: would {result.action.value} {d.plugin_id} {change}")
    else:
        _echo(f"{result.action.value}: {d.plugin_id} {change}")
    _echo("note: checks stay disabled until a target manifest enables them")


@plugins_app.command("list")
def plugins_list(as_json: JsonOpt = False) -> None:
    """List registered plugins with their current availability."""
    try:
        registry = load_registry(Store())
    except (RegistryError, StoreError) as exc:
        raise _fail(str(exc)) from exc
    if as_json:
        rows = [
            {
                "plugin_id": p.plugin_id,
                "version": p.version,
                "digest": p.digest,
                "availability": p.availability.value,
                "reason": p.reason,
                "checks": [f"{p.plugin_id}/{c.id}" for c in p.descriptor.checks]
                if p.descriptor
                else [],
            }
            for p in registry.plugins
        ]
        typer.echo(json.dumps(rows, indent=2, sort_keys=True))
        return
    if not registry.plugins:
        _echo("no plugins registered")
        return
    for p in registry.plugins:
        checks = len(p.descriptor.checks) if p.descriptor else 0
        note = f"  ({p.reason})" if p.reason else ""
        _row(p.plugin_id, p.version, p.availability.value, f"checks={checks}", note=note)


@plugins_app.command("show")
def plugins_show(plugin_id: str) -> None:
    """Show one registered plugin, its checks and its lifecycle history."""
    try:
        store = Store()
        plugin = load_registry(store).get(plugin_id)
        events = store.plugin_events(plugin_id)
    except (RegistryError, StoreError) as exc:
        raise _fail(str(exc)) from exc
    if plugin is None:
        raise _fail(f"unknown plugin {plugin_id!r}")
    note = f" ({plugin.reason})" if plugin.reason else ""
    _echo(f"{plugin.plugin_id} {plugin.version}  {plugin.availability.value}{note}")
    _echo(f"  source {plugin.source}")
    _echo(f"  digest {plugin.digest}")
    if plugin.descriptor:
        _describe(PackageInfo(Path(plugin.source), plugin.digest, plugin.descriptor, None))
    _echo("history:")
    for e in events:
        versions = " -> ".join(v for v in (e.from_version, e.to_version) if v)
        extra = f"  {e.note}" if e.note else ""
        _echo(f"  {e.at}  {e.action:<9} {versions}  host {e.host_api}{extra}")


@plugins_app.command("remove")
def plugins_remove(plugin_id: str) -> None:
    """Remove a registration. Package files and historical reports are not touched."""
    try:
        removed = unregister(Store(), plugin_id)
    except StoreError as exc:
        raise _fail(str(exc)) from exc
    if not removed:
        raise _fail(f"unknown plugin {plugin_id!r}")
    _echo(f"removed {plugin_id}")


@plugins_app.command("config")
def plugins_config(
    check_id: Annotated[str, typer.Argument(help="<plugin-id>/<check-id> or a module alias.")],
    settings: Annotated[
        Path | None, typer.Option("--settings", help="YAML mapping of check settings.")
    ] = None,
    as_json: JsonOpt = False,
) -> None:
    """Validate settings for a registered check and print the effective configuration."""
    raw: Any = {}
    if settings is not None:
        try:
            if settings.stat().st_size > MAX_SETTINGS_BYTES:
                raise _fail(f"settings file is larger than {MAX_SETTINGS_BYTES} bytes")
            raw = yaml.safe_load(settings.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            raise _fail(f"cannot read settings: {exc}") from exc
        if raw is None:  # an empty document means no settings; false, 0 and [] do not
            raw = {}
        if not isinstance(raw, dict):
            raise _fail("settings must be a YAML mapping")
    try:
        registered = load_registry(Store()).check(check_id)
    except (RegistryError, StoreError) as exc:
        raise _fail(str(exc)) from exc
    if registered is None:
        raise _fail(f"unknown check {check_id!r}")
    if not registered.available:
        plugin = registered.plugin
        raise _fail(
            f"{plugin.plugin_id} is {plugin.availability.value}: {plugin.reason};"
            " settings are not validated against a package that cannot be verified"
        )
    try:
        effective = effective_check_config(registered.check_id, registered.check, raw)
    except CheckConfigError as exc:
        raise _fail(str(exc), exc.problems) from exc
    body = {
        "check": effective.check_id,
        "schema_version": effective.schema_version,
        "values": effective.values,
        "sources": effective.sources,
        "digest": effective.digest,
    }
    if as_json:
        typer.echo(json.dumps(body, indent=2, sort_keys=True))
        return
    _echo(f"{effective.check_id}  config schema v{effective.schema_version}")
    for name, value in effective.values.items():
        _echo(f"  {name} = {json.dumps(value)}  ({effective.sources[name]})")
    _echo(f"digest {effective.digest}")


@plugins_app.command("schema")
def plugins_schema() -> None:
    """Print the JSON Schema for v1 plugin descriptors."""
    typer.echo(json.dumps(descriptor_json_schema(), indent=2, sort_keys=True))


@bundle_app.command("list")
def bundle_list() -> None:
    """List the bundled packages, whether they match their lock, and their registration."""
    try:
        locked = load_lock()
        actual = {p.directory: p for p in compute()}
        registry = load_registry(Store())
    except (BundleError, RegistryError, StoreError) as exc:
        raise _fail(str(exc)) from exc
    for p in locked:
        on_disk = actual.get(p.directory)
        intact = "matches lock" if on_disk and on_disk.digest == p.digest else "DIFFERS FROM LOCK"
        installed = registry.get(p.plugin_id)
        if installed is None:
            state = "not registered"
        elif installed.digest == p.digest and installed.available:
            state = "registered"
        else:
            state = f"registered, {installed.availability.value}: run `bundle add --upgrade`"
        _row(p.plugin_id, p.version, intact, state)
        _echo(f"  digest {p.digest}")


@bundle_app.command("add")
def bundle_add(
    upgrade: Annotated[
        bool, typer.Option("--upgrade", help="Replace an earlier registration of the bundle.")
    ] = False,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Validate and show the effect only.")
    ] = False,
) -> None:
    """Register every bundled package, pinned to the digest this release ships.

    A package whose contents no longer match its lock is refused. Registration grants no
    permission and enables nothing: the bundled checks take over the built-in quality keys
    (aliases) and still run only where a manifest and profile select them.
    """
    try:
        locked = load_lock()
        problems = drift(locked, compute())
        if problems:
            raise _fail(
                "the bundled packages do not match their lock; reinstall SaraSec", tuple(problems)
            )
        store = Store()
        for p in locked:
            existing = store.get_plugin(p.plugin_id)
            if (
                existing
                and existing.package_digest == p.digest
                and existing.source_path == str(p.path)
            ):
                _echo(f"unchanged: {p.plugin_id} {p.version} is already registered")
                continue
            result = register_package(store, p.path, p.digest, upgrade=upgrade, dry_run=dry_run)
            verb = f"dry run: would {result.action.value}" if dry_run else result.action.value
            _echo(f"{verb}: {p.plugin_id} {p.version}")
            for check_id in sorted(result.added_checks):
                _echo(f"  check {check_id}")
    except (BundleError, RegistryError, StoreError) as exc:
        details = exc.problems if isinstance(exc, RegistryError) else ()
        raise _fail(str(exc), details) from exc
    _echo("note: registration enables nothing; set report paths in plugin_checks settings")
