import http.client
import json
import logging
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ValidationError
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from netpassport.models import AppId
from netpassport.upload_schema import MAX_SCAN_BYTES, ScanUpload
from netpassport_server.queue import ScanQueue, redis_connection
from netpassport_server.reports import (
    AppNetwork,
    NetworkResult,
    NetworkSummary,
    Report,
    app_networks,
    network_summary,
    read_report,
    search_networks,
)
from netpassport_server.settings import Settings, database, sessions
from netpassport_server.store import ScanConflict, create_scan, publish_pending

logger = logging.getLogger(__name__)


class AcceptedScan(BaseModel):
    slug: str
    status: Literal["accepted"] = "accepted"


async def read_upload(request: Request) -> ScanUpload:
    length_header = request.headers.get("content-length")
    if length_header is not None:
        try:
            length = int(length_header)
        except ValueError:
            raise HTTPException(400, "Invalid Content-Length") from None
        if length < 0:
            raise HTTPException(400, "Invalid Content-Length")
        if length > MAX_SCAN_BYTES:
            raise HTTPException(413, "Scan payload exceeds the limit")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_SCAN_BYTES:
            raise HTTPException(413, "Scan payload exceeds the limit")
        body.extend(chunk)
    try:
        return ScanUpload.model_validate_json(body)
    except ValidationError:
        raise HTTPException(422, "Invalid scan payload") from None


def probe_config(url: str) -> bytes:
    probe = urlsplit(url)
    if not probe.hostname or probe.scheme not in {"http", "https"}:
        raise ValueError("Invalid probe origin")
    connection_type = (
        http.client.HTTPSConnection
        if probe.scheme == "https"
        else (http.client.HTTPConnection)
    )
    connection = connection_type(probe.hostname, probe.port, timeout=3)
    try:
        connection.request("GET", probe.path.rstrip("/") + "/v1/probe/config")
        response = connection.getresponse()
        if response.status != 200:
            raise OSError("Probe configuration unavailable")
        data = response.read(16_385)
        if len(data) > 16_384 or not isinstance(json.loads(data), dict):
            raise ValueError("Invalid probe configuration")
        return data
    finally:
        connection.close()


def create_app(settings: Settings | None = None) -> FastAPI:
    config = settings or Settings.load()
    engine = database(config.database_url)
    factory = sessions(engine)
    redis = redis_connection(config.redis_url)
    queue = ScanQueue(redis, config)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            redis.close()
            engine.dispose()

    app = FastAPI(title="NetPassport", lifespan=lifespan)

    def check_rate(peer: str) -> None:
        try:
            allowed = queue.allow_upload(peer)
        except RedisError:
            raise HTTPException(503, "Scan intake temporarily unavailable") from None
        if not allowed:
            raise HTTPException(
                429,
                "Scan upload rate limit exceeded",
                headers={"Retry-After": str(config.rate_window_seconds)},
            )

    def accept(upload: ScanUpload) -> AcceptedScan:
        try:
            slug = create_scan(factory, upload)
        except ScanConflict:
            raise HTTPException(
                409, "Scan ID already has a different payload"
            ) from None
        except SQLAlchemyError:
            raise HTTPException(503, "Scan intake temporarily unavailable") from None
        try:
            publish_pending(factory, queue, upload.scan_id)
        except (SQLAlchemyError, RedisError):
            logger.warning("Scan is stored and publication will be retried")
        return AcceptedScan(slug=slug)

    @app.post("/v1/scans", status_code=202, response_model=AcceptedScan)
    async def submit(request: Request) -> AcceptedScan:
        await run_in_threadpool(
            check_rate, request.client.host if request.client else ""
        )
        upload = await read_upload(request)
        return await run_in_threadpool(accept, upload)

    @app.get("/v1/reports/{slug}")
    def get_report(slug: str) -> Report:
        if re.fullmatch(r"[A-Za-z0-9_-]{16}", slug) is None:
            raise HTTPException(404, "Report not found")
        with factory() as session:
            report = read_report(session, slug)
        if report is None:
            raise HTTPException(404, "Report not found")
        return report

    @app.get("/v1/networks/search")
    def search(
        q: Annotated[str, Query(max_length=80)] = "",
        limit: Annotated[int, Query(ge=1, le=50)] = 20,
    ) -> list[NetworkResult]:
        with factory() as session:
            return search_networks(session, q, limit)

    @app.get("/v1/networks/{id}/summary")
    def summary(id: UUID) -> NetworkSummary:
        with factory() as session:
            result = network_summary(session, id)
        if result is None:
            raise HTTPException(404, "Network not found")
        return result

    @app.get("/v1/apps/{app}/networks")
    def ranking(
        app: AppId,
        q: Annotated[str, Query(max_length=80)] = "",
        limit: Annotated[int, Query(ge=1, le=50)] = 20,
    ) -> list[AppNetwork]:
        with factory() as session:
            return app_networks(session, app, q, limit)

    @app.get("/v1/probe/config")
    def get_probe_config() -> Response:
        try:
            return Response(
                probe_config(config.probe_url), media_type="application/json"
            )
        except (OSError, ValueError, http.client.HTTPException):
            raise HTTPException(503, "Probe configuration unavailable") from None

    @app.get("/healthz")
    def health() -> dict[str, str]:
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            if not redis.ping():
                raise RedisError("Redis did not acknowledge readiness")
        except (SQLAlchemyError, RedisError):
            raise HTTPException(503, "Services unavailable") from None
        return {"status": "ok"}

    return app


app = create_app()
