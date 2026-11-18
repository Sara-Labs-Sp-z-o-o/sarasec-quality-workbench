from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_summary_store import summary

from sarasec.remote.api import CoordinatorConfig, app_from_environment, create_app
from sarasec.remote.summary import MAX_SUMMARY_BYTES

READ = "1" * 64
WRITE = "2" * 64
OTHER_READ = "3" * 64
OTHER_WRITE = "4" * 64
RUNS = "/v1/projects/t1/runs"
RUN = f"{RUNS}/{'a' * 32}"
PROJECTS = [
    {
        "target_id": "t1",
        "repository": "o/r",
        "read_token_env": "READ_ONE",
        "write_token_env": "WRITE_ONE",
    },
    {
        "target_id": "t2",
        "repository": "o/r",
        "read_token_env": "READ_TWO",
        "write_token_env": "WRITE_TWO",
    },
]


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    for name, token in (
        ("READ_ONE", READ),
        ("WRITE_ONE", WRITE),
        ("READ_TWO", OTHER_READ),
        ("WRITE_TWO", OTHER_WRITE),
    ):
        monkeypatch.setenv(name, token)
    config = tmp_path / "projects.json"
    config.write_text(json.dumps({"projects": PROJECTS, "max_per_project": 1}))
    monkeypatch.setenv("SARASEC_COORDINATOR_CONFIG", str(config))
    monkeypatch.setenv("SARASEC_COORDINATOR_DATA", str(tmp_path / "store"))
    with TestClient(app_from_environment()) as session:
        yield session


def test_tokens_scope_access_and_retries_preserve_the_summary(client: TestClient) -> None:
    artifact = summary().model_dump_json()
    assert client.get(RUN, headers=auth(READ)).status_code == 404
    assert client.post(RUNS, headers=auth(READ), content=artifact).status_code == 401
    assert client.post(RUNS, headers=auth(OTHER_WRITE), content=artifact).status_code == 401
    assert client.post(RUNS, headers=auth(WRITE), content=artifact).status_code == 201
    assert client.post(RUNS, headers=auth(WRITE), content=artifact).status_code == 204
    assert client.get(RUN, headers=auth(WRITE)).status_code == 401
    assert client.get(RUN, headers=auth(OTHER_READ)).status_code == 401
    assert client.get(RUN.replace("/t1/", "/t2/"), headers=auth(OTHER_READ)).status_code == 404
    result = client.get(RUN, headers=auth(READ))
    assert result.content.decode() == artifact
    assert result.headers["Cache-Control"] == "no-store"


def test_upload_rejects_mismatch_conflict_and_full_project(client: TestClient) -> None:
    assert (
        client.post(
            RUNS, headers=auth(WRITE), json=summary(repository="o/other").model_dump(mode="json")
        ).status_code
        == 403
    )
    artifact = summary()
    assert (
        client.post(RUNS, headers=auth(WRITE), content=artifact.model_dump_json()).status_code
        == 201
    )
    diff = artifact.model_copy(update={"finding_count": 10})
    assert client.post(RUNS, headers=auth(WRITE), content=diff.model_dump_json()).status_code == 409
    next_run = summary("b" * 32)
    assert (
        client.post(RUNS, headers=auth(WRITE), content=next_run.model_dump_json()).status_code
        == 429
    )


def test_ingress_requires_auth_before_parsing_and_caps_stream(client: TestClient) -> None:
    invalid = b"private marker"
    assert client.post(RUNS, content=invalid).status_code == 401
    response = client.post(RUNS, headers=auth(WRITE), content=invalid)
    assert response.status_code == 400 and invalid not in response.content
    body = (part for part in (b" " * MAX_SUMMARY_BYTES, b" "))
    assert client.post(RUNS, headers=auth(WRITE), content=body).status_code == 413


def test_app_rejects_token_reuse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("READ_ONE", READ)
    monkeypatch.setenv("WRITE_ONE", READ)
    config = CoordinatorConfig.model_validate_json(json.dumps({"projects": PROJECTS[:1]}))
    with pytest.raises(ValueError, match="tokens must be unique"):
        create_app(config, tmp_path)
