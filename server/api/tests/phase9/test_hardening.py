import asyncio
import json
import logging
import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi import HTTPException, Request
from fastapi.routing import APIRoute

from netpassport_server import api
from netpassport_server.settings import Settings, cors_origins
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


PIN = "ab" * 32


@contextmanager
def advertised_config(document: object) -> Iterator[str]:
    body = json.dumps(document).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_address[1]}"
        finally:
            server.shutdown()
            thread.join(timeout=5)


def test_probe_pin_accepts_openssl_and_plain_formats() -> None:
    colons = ":".join(["AB"] * 32)
    for value, expected in ((colons, PIN), (f" {PIN} ", PIN), ("", None)):
        env = {"NETPASSPORT_PROBE_FINGERPRINT": value}
        assert Settings.load(env).probe_fingerprint == expected
    assert Settings.load({}).probe_fingerprint is None
    with pytest.raises(ValueError, match="NETPASSPORT_PROBE_FINGERPRINT"):
        Settings.load({"NETPASSPORT_PROBE_FINGERPRINT": "ab" * 20})


@pytest.mark.parametrize("fingerprint", ["cd" * 32, None, 7])
def test_pinned_api_withholds_a_config_with_another_certificate(
    fingerprint: object, caplog: pytest.LogCaptureFixture
) -> None:
    document = {"tcp_ports": [22], "tls_fingerprint_sha256": fingerprint}
    with advertised_config(document) as url:
        assert json.loads(api.probe_config(url)) == document
        env = {
            "NETPASSPORT_PROBE_URL": url,
            "NETPASSPORT_PROBE_FINGERPRINT": PIN,
        }
        app = api.create_app(Settings.load(env))
        [route] = [
            route
            for route in app.routes
            if isinstance(route, APIRoute) and route.path == "/v1/probe/config"
        ]
        with caplog.at_level(logging.ERROR), pytest.raises(HTTPException) as error:
            route.endpoint()
    assert error.value.status_code == 503
    assert "probe_fingerprint_mismatch" in caplog.text


def test_pinned_api_serves_the_matching_config() -> None:
    document = {"tcp_ports": [22], "tls_fingerprint_sha256": PIN}
    with advertised_config(document) as url:
        assert json.loads(api.probe_config(url, PIN)) == document
