"""Inspect the local state database."""

import sqlite3

import typer

from sarasec.core.store import Store, StoreError
from sarasec.core.text import safe_text

state_app = typer.Typer(help="Inspect local SQLite state.", no_args_is_help=True)


@state_app.command("check")
def check() -> None:
    """Check the existing local database structure and foreign keys read-only."""
    store = Store()
    try:
        if not store.path.is_file():
            typer.echo("No local state database exists.", err=True)
            raise typer.Exit(3)
        healthy = store.check_integrity(read_only=True)
    except (OSError, ValueError, sqlite3.Error, StoreError) as exc:
        typer.echo(f"Cannot check local state. {safe_text(str(exc))}", err=True)
        raise typer.Exit(3) from None
    if not healthy:
        typer.echo("Local SQLite integrity check failed.", err=True)
        raise typer.Exit(3)
    typer.echo("Local SQLite integrity check passed.")
