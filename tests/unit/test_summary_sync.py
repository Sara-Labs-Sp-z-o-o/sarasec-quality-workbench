from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from policy_support import record, sealed
from typer.testing import CliRunner

from sarasec.cli.app import app
from sarasec.core.store import Store
from sarasec.remote import client
from sarasec.remote.api import CoordinatorConfig, create_app
from sarasec.remote.summary import summarize

RUN_ID = "a" * 32
READ = "1" * 64
WRITE = "2" * 64


def save_run() -> None:
    Store().save_run(sealed(record(head=None).model_copy(update={"run_id": RUN_ID})))


def test_preview_needs_no_token_or_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    save_run()
    monkeypatch.delenv("SARASEC_SYNC_TOKEN", raising=False)

    def unexpected(*args: object) -> Any:
        pytest.fail("preview contacted the coordinator")

    monkeypatch.setattr(client, "_exchange", unexpected)
    result = CliRunner().invoke(
        app, ["sync", "push", "--url", "https://coordinator.example", "--run-id", RUN_ID]
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["run_id"] == RUN_ID
    assert "coordinator.example" in result.stderr


@pytest.mark.parametrize(
    "url",
    [
        "http://coordinator.example",
        "https://user@coordinator.example",
        "https://host/path",
        "https://host?query",
        "https://host:0",
        "https://host..example",
        "https://" + "a" * 64 + ".example",
        "https://[::1]garbage",
        "https://host\n",
    ],
)
def test_only_origin_urls_are_accepted(url: str) -> None:
    with pytest.raises(client.SyncError):
        client.endpoint(url, allow_loopback_http=True)


def test_pull_rejects_a_different_repository(monkeypatch: pytest.MonkeyPatch) -> None:
    foreign = summarize(
        sealed(record(head=None, repository="o/other").model_copy(update={"run_id": RUN_ID}))
    )
    monkeypatch.setattr(client, "_exchange", lambda *_: (200, foreign.model_dump_json().encode()))
    origin = client.endpoint("https://coordinator.example", allow_loopback_http=False)
    with pytest.raises(client.SyncError, match="different project"):
        client.pull(origin, "t1", "o/r", RUN_ID)


def test_cli_push_and_pull_through_real_loopback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    save_run()
    monkeypatch.setenv("READ_TEST", READ)
    monkeypatch.setenv("WRITE_TEST", WRITE)
    config = CoordinatorConfig.model_validate_json(
        '{"projects":[{"target_id":"t1","repository":"o/r",'
        '"read_token_env":"READ_TEST","write_token_env":"WRITE_TEST"}]}'
    )
    service = create_app(config, tmp_path / "coordinator")
    server = uvicorn.Server(
        uvicorn.Config(service, log_level="warning", access_log=False, ws="none")
    )
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        worker = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 5
            while not server.started and worker.is_alive() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.started
            args = ["--url", origin, "--run-id", RUN_ID]
            cli = CliRunner()
            monkeypatch.setenv("SARASEC_SYNC_TOKEN", WRITE)
            result = cli.invoke(app, ["sync", "push", *args, "--send"])
            assert result.exit_code == 3
            args.append("--allow-loopback-http")
            result = cli.invoke(app, ["sync", "push", *args, "--send"])
            assert result.exit_code == 0, result.output
            repeated = cli.invoke(app, ["sync", "push", *args, "--send"])
            assert repeated.exit_code == 0 and "already stored" in repeated.stdout
            monkeypatch.setenv("SARASEC_SYNC_TOKEN", READ)
            download = cli.invoke(
                app, ["sync", "pull", *args, "--target", "t1", "--repository", "o/r"]
            )
            assert download.exit_code == 0, download.output
            assert json.loads(download.stdout)["run_id"] == RUN_ID
        finally:
            server.should_exit = True
            worker.join(timeout=5)
        assert not worker.is_alive()
