"""Explicit preview/generation of source-free local model advice receipts."""

from pathlib import Path
from typing import Annotated

import typer

from sarasec.advisory import ollama
from sarasec.advisory.contract import AdviceError, canonical
from sarasec.config.loader import ConfigError, load_manifest
from sarasec.plugins.config import CheckConfigError
from sarasec.plugins.descriptor import DescriptorError

assist_app = typer.Typer(
    help="Preview or request optional local model advice.", no_args_is_help=True
)


@assist_app.command("review")
def review(
    manifest: Annotated[Path, typer.Option(help="Target manifest with explicit advice settings.")],
    repo: Annotated[
        Path, typer.Option(help="Checkout holding the selected report artifact.")
    ] = Path("."),
    send: Annotated[
        bool, typer.Option("--send", help="Send the previewed metadata to approved local Ollama.")
    ] = False,
) -> None:
    """Preview by default; --send emits an unverified advice receipt on stdout.

    No source, paths, source ranges, messages or evidence enter the model request. No
    downloads, remote/cloud providers, tools or fixes. Ingestion requires retention opt-in.
    """
    try:
        config, source, raw, selected, request = ollama.prepare(load_manifest(manifest), repo)
        result = (
            ollama.generate(config, source, raw, selected, request)
            if send
            else ollama.preview(config, selected, request)
        )
    except AdviceError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(3) from None
    except (ConfigError, CheckConfigError, DescriptorError):
        # Do not echo validation inputs or raw provider/manifest text.
        typer.echo(
            "error: advice configuration rejected; verify the manifest and plugin settings",
            err=True,
        )
        raise typer.Exit(3) from None
    typer.echo(canonical(result))
