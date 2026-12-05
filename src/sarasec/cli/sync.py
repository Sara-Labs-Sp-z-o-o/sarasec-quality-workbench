"""Optional run summary exchange with an explicitly selected coordinator."""

from typing import Annotated

import typer

from sarasec.core.store import Store, StoreError
from sarasec.remote import client
from sarasec.remote.summary import SummaryError, summarize

sync_app = typer.Typer(help="Preview, publish or fetch a run summary.", no_args_is_help=True)

Origin = Annotated[str, typer.Option("--url", help="Coordinator HTTPS origin.")]
Loopback = Annotated[
    bool, typer.Option("--allow-loopback-http", help="Allow HTTP to 127.0.0.1 for local testing.")
]


@sync_app.command("push")
def push(
    run_id: Annotated[str, typer.Option(help="Stored run ID.")],
    url: Origin,
    send: Annotated[bool, typer.Option("--send", help="Publish the previewed summary.")] = False,
    allow_loopback_http: Loopback = False,
) -> None:
    """Preview a stored run summary or publish it with --send."""
    try:
        destination = client.endpoint(url, allow_loopback_http=allow_loopback_http)
        record = Store().get_run(run_id)
        if record is None:
            raise SummaryError("stored run not found")
        summary = summarize(record)
        if send:
            created = client.push(destination, summary)
            typer.echo("stored run summary" if created else "run summary already stored")
        else:
            typer.echo(f"Destination: {destination.origin}", err=True)
            typer.echo(summary.model_dump_json(indent=2))
    except (SummaryError, StoreError, client.SyncError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(3) from None


@sync_app.command("pull")
def pull(
    run_id: Annotated[str, typer.Option(help="Run ID to fetch.")],
    target: Annotated[str, typer.Option(help="Expected target ID.")],
    repository: Annotated[str, typer.Option(help="Expected repository identifier.")],
    url: Origin,
    allow_loopback_http: Loopback = False,
) -> None:
    """Fetch a project-scoped run summary and write JSON to stdout."""
    try:
        destination = client.endpoint(url, allow_loopback_http=allow_loopback_http)
        summary = client.pull(destination, target, repository, run_id)
        typer.echo(summary.model_dump_json(indent=2))
    except (SummaryError, client.SyncError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(3) from None
