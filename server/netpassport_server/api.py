import asyncio
import http.client
import json
import logging
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from time import monotonic
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ValidationError
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from netpassport.models import AppId
from netpassport.upload_schema import MAX_SCAN_BYTES, ScanUpload
from netpassport_server.events import log_event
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
from netpassport_server.store import (
    ScanConflict,
    create_scan,
    delete_scan,
    publish_pending,
)

UPLOAD_SECONDS = 10
HTTP_METHODS = {"GET", "POST", "HEAD", "OPTIONS", "PUT", "PATCH", "DELETE"}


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
    try:
        async with asyncio.timeout(UPLOAD_SECONDS):
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_SCAN_BYTES:
                    raise HTTPException(413, "Scan payload exceeds the limit")
                body.extend(chunk)
    except TimeoutError:
        raise HTTPException(408, "Scan upload timed out") from None
    try:
        return ScanUpload.model_validate_json(body)
    except ValidationError:
        raise HTTPException(422, "Invalid scan payload") from None


class UntrustedProbe(ValueError):
    """The probe advertises a certificate other than the one the operator pinned."""


def probe_config(url: str, fingerprint: str | None = None) -> bytes:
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
        document = json.loads(data) if len(data) <= 16_384 else None
        if not isinstance(document, dict):
            raise ValueError("Invalid probe configuration")
        if (
            fingerprint is not None
            and document.get("tls_fingerprint_sha256") != fingerprint
        ):
            raise UntrustedProbe("The probe certificate does not match the pin")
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
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
        expose_headers=["X-Request-ID", "Retry-After"],
    )

    @app.middleware("http")
    async def request_log(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        request_id = uuid4().hex
        request.state.request_id = request_id
        started = monotonic()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            response.headers["X-Request-ID"] = request_id
            return response
        finally:
            method = request.method if request.method in HTTP_METHODS else "OTHER"
            route = getattr(request.scope.get("route"), "path", None)
            log_event(
                logging.INFO,
                "http_request",
                request_id=request_id,
                method=method,
                route=route if isinstance(route, str) else "unmatched",
                status=status,
                duration_ms=round((monotonic() - started) * 1000),
            )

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

    def accept(upload: ScanUpload, request_id: str) -> AcceptedScan:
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
            log_event(logging.WARNING, "scan_publish_deferred", request_id=request_id)
        return AcceptedScan(slug=slug)

    @app.post("/v1/scans", status_code=202, response_model=AcceptedScan)
    async def submit(request: Request) -> AcceptedScan:
        await run_in_threadpool(
            check_rate, request.client.host if request.client else ""
        )
        content_type = request.headers.get("content-type")
        if (
            content_type
            and content_type.split(";", 1)[0].strip().lower() != "application/json"
        ):
            raise HTTPException(415, "Scan uploads use application/json")
        upload = await read_upload(request)
        return await run_in_threadpool(accept, upload, request.state.request_id)

    @app.delete("/v1/scans/{scan_id}", status_code=204)
    def delete(scan_id: UUID, request: Request) -> None:
        check_rate(request.client.host if request.client else "")
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        try:
            deleted = scheme.lower() == "bearer" and delete_scan(
                factory, scan_id, token
            )
        except SQLAlchemyError:
            raise HTTPException(503, "Scan deletion temporarily unavailable") from None
        # Scan IDs are public, so a wrong token looks the same as a missing scan.
        if not deleted:
            raise HTTPException(404, "Report not found")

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
                probe_config(config.probe_url, config.probe_fingerprint),
                media_type="application/json",
            )
        except UntrustedProbe:
            log_event(logging.ERROR, "probe_fingerprint_mismatch")
            raise HTTPException(503, "Probe configuration unavailable") from None
        except (OSError, ValueError, http.client.HTTPException):
            raise HTTPException(503, "Probe configuration unavailable") from None

    @app.get("/livez")
    def live() -> dict[str, str]:
        return {"status": "ok"}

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
