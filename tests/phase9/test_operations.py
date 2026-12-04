import http.client
import json
import re
import subprocess
from pathlib import Path
from urllib.request import urlopen

import pytest

from netpassport_server.seed import seed
from tests.phase6.test_backend_integration import Backend
from tests.phase6.test_backend_integration import backend as backend
from tests.phase6.test_backend_integration import (
    backend_environment as backend_environment,
)
from tests.phase6.test_backend_integration import rate_limit as rate_limit

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]


def test_response_request_id_matches_privacy_safe_structured_log() -> None:
    marker = "203.0.113.77"
    connection = http.client.HTTPConnection("127.0.0.1", 8000, timeout=5)
    try:
        connection.request(
            "GET", f"/v1/networks/search?q={marker}", headers={"X-Request-ID": marker}
        )
        response = connection.getresponse()
        assert response.status == 200
        request_id = response.getheader("X-Request-ID")
        assert request_id is not None and re.fullmatch(r"[a-f0-9]{32}", request_id)
    finally:
        connection.close()

    logs = subprocess.check_output(
        [
            "docker",
            "compose",
            "logs",
            "--no-color",
            "--no-log-prefix",
            "--tail",
            "50",
            "api",
        ],
        cwd=ROOT,
        text=True,
        timeout=15,
    )
    [entry] = [
        json.loads(line)
        for line in logs.splitlines()
        if line.startswith("{") and request_id in line
    ]
    assert entry["request_id"] == request_id
    assert entry["event"] == "http_request"
    assert entry["method"] == "GET"
    assert entry["route"] == "/v1/networks/search"
    assert entry["status"] == 200
    assert entry["duration_ms"] >= 0
    assert marker not in json.dumps(entry)


def test_cors_limits_preflights_and_api_rejects_non_json_uploads(
    backend_environment: Backend,
) -> None:
    allowed = "https://dashboard.example.test"
    backend_environment.env["NETPASSPORT_CORS_ORIGINS"] = allowed
    with backend_environment.api():
        connection = http.client.HTTPConnection(
            "127.0.0.1", backend_environment.port, timeout=5
        )
        try:
            for origin, expected in ((allowed, 200), ("https://other.test", 400)):
                connection.request(
                    "OPTIONS",
                    "/v1/scans",
                    headers={
                        "Origin": origin,
                        "Access-Control-Request-Method": "POST",
                        "Access-Control-Request-Headers": "Content-Type",
                    },
                )
                response = connection.getresponse()
                assert response.status == expected
                assert response.getheader("Access-Control-Allow-Origin") == (
                    origin if origin == allowed else None
                )
                assert response.getheader("X-Request-ID")
                response.read()

            connection.request(
                "POST",
                "/v1/scans",
                body=b"{}",
                headers={
                    "Origin": allowed,
                    "Content-Type": "text/plain",
                },
            )
            response = connection.getresponse()
            assert response.status == 415
            assert response.getheader("Access-Control-Allow-Origin") == allowed
            exposed = response.getheader("Access-Control-Expose-Headers") or ""
            assert "X-Request-ID" in exposed
            assert backend_environment.counts()["scans"] == 0
        finally:
            connection.close()


def test_running_services_report_healthy() -> None:
    for url in (
        "http://127.0.0.1:8000/livez",
        "http://127.0.0.1:8000/healthz",
        "http://127.0.0.1:18000/healthz",
    ):
        with urlopen(url, timeout=5) as response:
            assert response.status == 200
            assert json.load(response) == {"status": "ok"}
    subprocess.run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "worker",
            "python",
            "-m",
            "netpassport_server.worker_health",
        ],
        cwd=ROOT,
        check=True,
        timeout=15,
    )


def test_demo_seed_creates_three_ready_scans_and_can_be_rerun(backend: Backend) -> None:
    origin = f"http://127.0.0.1:{backend.port}"
    with backend.worker():
        reports = seed(origin)
        assert seed(origin) == reports
    assert len(reports) == 3
    assert backend.counts()["scans"] == 3
    assert backend.counts()["networks"] == 3
    report = backend.ready(reports["Campus library (demo)"])
    assert report is not None
    verdicts = {verdict["app"]: verdict["status"] for verdict in report["verdicts"]}
    assert verdicts["git_ssh"] == "blocked"
    assert verdicts["video_call"] == "ok"
