"""Inspect the local state database."""

import sqlite3
from pathlib import Path
from typing import Annotated

import typer

from sarasec.core.store import Store, StoreError
from sarasec.core.text import safe_text

state_app = typer.Typer(help="Inspect local SQLite state.", no_args_is_help=True)


@state_app.command("check")
def check(
    database: Annotated[
        Path | None, typer.Option(help="Verify a specific SaraSec database or backup file.")
    ] = None,
) -> None:
    """Check the selected database structure and foreign keys read-only."""
    store = Store()
    try:
        if database is not None:
            database = database.expanduser()
        if not (database or store.path).is_file():
            message = (
                f"No state database file at {safe_text(str(database))}."
                if database is not None
                else "No local state database exists."
            )
            typer.echo(message, err=True)
            raise typer.Exit(3)
        healthy = store.check_integrity(read_only=True, database=database)
    except (OSError, RuntimeError, ValueError, sqlite3.Error, StoreError) as exc:
        typer.echo(f"Cannot check local state. {safe_text(str(exc))}", err=True)
        raise typer.Exit(3) from None
    if not healthy:
        typer.echo("Local SQLite integrity check failed.", err=True)
        raise typer.Exit(3)
    typer.echo("Local SQLite integrity check passed.")


@state_app.command("backup")
def backup(out: Annotated[Path, typer.Option(help="New file for the SQLite backup.")]) -> None:
    """Write a consistent local SQLite snapshot to a new file."""
    try:
        destination = out.expanduser().absolute()
        Store().backup(destination)
    except FileExistsError:
        typer.echo("Backup destination or a SQLite sidecar already exists.", err=True)
        raise typer.Exit(3) from None
    except (OSError, RuntimeError, ValueError, sqlite3.Error, StoreError) as exc:
        typer.echo(f"Cannot back up local state. {safe_text(str(exc))}", err=True)
        raise typer.Exit(3) from None
    typer.echo(f"Saved local state backup to {safe_text(str(destination))}.")
