import asyncio
import os
from pathlib import Path

import pytest
from fastapi import HTTPException, Request

from netpassport_server import api
from netpassport_server.settings import cors_origins
from netpassport_server.worker_health import MAX_HEARTBEAT_AGE, healthy

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("value", ["*", "null", "https://ui.test/", "https://x@y.test"])
def test_cors_origins_reject_wildcard_and_non_origin_values(value: str) -> None:
    with pytest.raises(ValueError, match="explicit HTTP origins"):
        cors_origins(value)


def test_cors_origins_support_distinct_host_and_port() -> None:
    assert cors_origins("https://ui.test, http://localhost:5173") == (
        "https://ui.test",
        "http://localhost:5173",
    )


def test_upload_timeout_cancels_stalled_receive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cancelled = False

    async def receive() -> dict[str, object]:
        nonlocal cancelled
        try:
            await asyncio.Event().wait()
        finally:
            cancelled = True
        return {"type": "http.request", "body": b""}

    monkeypatch.setattr(api, "UPLOAD_SECONDS", 0)
    request = Request({"type": "http", "headers": []}, receive)
    with pytest.raises(HTTPException) as error:
        asyncio.run(api.read_upload(request))
    assert error.value.status_code == 408
    assert cancelled


def test_worker_health_requires_a_current_heartbeat(tmp_path: Path) -> None:
    path = tmp_path / "worker-heartbeat"
    now = 1000.0
    assert not healthy(path, now)
    path.touch()
    os.utime(path, (now, now))
    assert healthy(path, now + MAX_HEARTBEAT_AGE - 1)
    assert not healthy(path, now + MAX_HEARTBEAT_AGE)
