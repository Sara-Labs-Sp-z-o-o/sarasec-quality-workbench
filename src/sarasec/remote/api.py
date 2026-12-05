"""Optional FastAPI service for authenticated run summary exchange."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import re
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi import Path as RoutePath
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from sarasec.remote.store import ProjectScope, SummaryCapacity, SummaryConflict, SummaryStore
from sarasec.remote.summary import (
    MAX_SUMMARY_BYTES,
    REPOSITORY_PATTERN,
    RUN_ID_PATTERN,
    TARGET_PATTERN,
    RunSummary,
    SummaryError,
    parse_summary,
)

logger = logging.getLogger(__name__)
TOKEN_PATTERN = re.compile(r"[0-9a-f]{64}")
EnvName = Annotated[str, Field(pattern=r"^[A-Z_][A-Z0-9_]{0,63}$")]
TargetId = Annotated[str, RoutePath(pattern=TARGET_PATTERN)]
RunId = Annotated[str, RoutePath(pattern=RUN_ID_PATTERN)]


class Project(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    target_id: Annotated[str, Field(pattern=TARGET_PATTERN)]
    repository: Annotated[str, Field(pattern=REPOSITORY_PATTERN)]
    read_token_env: EnvName
    write_token_env: EnvName


class CoordinatorConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    projects: Annotated[tuple[Project, ...], Field(min_length=1, max_length=64)]
    retention_hours: Annotated[int, Field(ge=1, le=2160)] = 168
    max_per_project: Annotated[int, Field(ge=1, le=10000)] = 1000


@dataclass(frozen=True)
class _Access:
    scope: ProjectScope
    read: bytes
    write: bytes


def _token_digest(secret: str) -> bytes:
    return hashlib.sha256(secret.encode("ascii")).digest()


async def _summary(request: Request) -> RunSummary:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(415, "expected application/json")
    data = bytearray()
    try:
        async with asyncio.timeout(10):
            async for chunk in request.stream():
                if len(data) + len(chunk) > MAX_SUMMARY_BYTES:
                    raise HTTPException(413, "summary exceeds the request limit")
                data.extend(chunk)
    except TimeoutError:
        raise HTTPException(408, "summary upload timed out") from None
    except ClientDisconnect:
        raise HTTPException(400, "summary upload disconnected") from None
    try:
        return parse_summary(bytes(data))
    except SummaryError:
        raise HTTPException(400, "invalid version 1 run summary") from None


def create_app(config: CoordinatorConfig, directory: Path) -> FastAPI:
    scopes: dict[str, _Access] = {}
    seen: set[bytes] = set()
    for project in config.projects:
        if project.target_id in scopes:
            raise ValueError("coordinator target IDs must be unique")
        digests = []
        for name in (project.read_token_env, project.write_token_env):
            secret = os.environ.get(name, "")
            if not TOKEN_PATTERN.fullmatch(secret):
                raise ValueError(f"{name} must contain a 64-character lowercase hex token")
            digest = _token_digest(secret)
            if digest in seen:
                raise ValueError("coordinator tokens must be unique across projects and roles")
            seen.add(digest)
            digests.append(digest)
        scopes[project.target_id] = _Access(
            ProjectScope(project.target_id, project.repository), digests[0], digests[1]
        )
    store = SummaryStore(
        directory,
        retention_seconds=config.retention_hours * 3600,
        max_per_project=config.max_per_project,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await run_in_threadpool(store.prune)

        async def prune_periodically() -> None:
            while True:
                await asyncio.sleep(300)
                try:
                    await run_in_threadpool(store.prune)
                except sqlite3.Error:
                    logger.warning("could not prune expired run summaries")

        task = asyncio.create_task(prune_periodically())
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    api = FastAPI(
        title="SaraSec summary coordinator",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        redirect_slashes=False,
        lifespan=lifespan,
    )

    def authorize(request: Request, target_id: str, role: Literal["read", "write"]) -> ProjectScope:
        headers = request.headers.getlist("authorization")
        scheme, sep, supplied = headers[0].partition(" ") if len(headers) == 1 else ("", "", "")
        project = scopes.get(target_id)
        if (
            not sep
            or scheme.lower() != "bearer"
            or not TOKEN_PATTERN.fullmatch(supplied)
            or project is None
            or not hmac.compare_digest(
                _token_digest(supplied), (project.read if role == "read" else project.write)
            )
        ):
            raise HTTPException(401, "invalid project credential", {"WWW-Authenticate": "Bearer"})
        return project.scope

    @api.post("/v1/projects/{target_id}/runs", response_model=None)
    async def upload(request: Request, target_id: TargetId) -> Response:
        scope = authorize(request, target_id, "write")
        summary = await _summary(request)
        if (summary.target_id, summary.repository) != (scope.target_id, scope.repository):
            raise HTTPException(403, "summary project does not match credential")
        try:
            created = await run_in_threadpool(store.put, scope, summary)
        except SummaryConflict:
            raise HTTPException(409, "run ID already has a different summary") from None
        except SummaryCapacity:
            raise HTTPException(429, "project summary capacity reached") from None
        except sqlite3.Error:
            raise HTTPException(503, "summary storage unavailable") from None
        return Response(status_code=201 if created else 204, headers={"Cache-Control": "no-store"})

    @api.get("/v1/projects/{target_id}/runs/{run_id}", response_model=None)
    def download(request: Request, target_id: TargetId, run_id: RunId) -> Response:
        scope = authorize(request, target_id, "read")
        try:
            summary = store.get(scope, run_id)
        except (sqlite3.Error, SummaryError):
            raise HTTPException(503, "summary storage unavailable") from None
        if summary is None:
            raise HTTPException(404, "run summary not found")
        return Response(
            summary.model_dump_json(),
            media_type="application/json",
            headers={"Cache-Control": "no-store"},
        )

    return api


def app_from_environment() -> FastAPI:
    """Uvicorn factory. Project definitions and storage are supplied by the operator."""
    try:
        config_value = os.environ["SARASEC_COORDINATOR_CONFIG"]
        data_value = os.environ["SARASEC_COORDINATOR_DATA"]
        if not config_value.strip() or not data_value.strip():
            raise KeyError("empty coordinator paths")
        config_path = Path(config_value)
        directory = Path(data_value)
        with config_path.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("coordinator configuration exceeds 64 KiB")
        config = CoordinatorConfig.model_validate_json(raw)
    except (KeyError, OSError, ValidationError):
        raise ValueError(
            "set valid SARASEC_COORDINATOR_CONFIG and SARASEC_COORDINATOR_DATA"
        ) from None
    return create_app(config, directory)
