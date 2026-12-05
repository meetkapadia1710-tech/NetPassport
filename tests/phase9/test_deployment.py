import http.client
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from probe.service import CERT, fingerprint
from scripts.scan_secrets import scan_file, scan_repo
from tests.phase6.test_backend_integration import Backend
from tests.phase6.test_backend_integration import backend as backend
from tests.phase6.test_backend_integration import (
    backend_environment as backend_environment,
)
from tests.phase6.test_backend_integration import rate_limit as rate_limit

ROOT = Path(__file__).resolve().parents[2]
POWERSHELL = shutil.which("pwsh") or shutil.which("powershell") or "pwsh"


@contextmanager
def tls_proxy(target_port: int) -> Iterator[int]:
    class Handler(BaseHTTPRequestHandler):
        def _forward(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else None
            headers = {}
            if content_type := self.headers.get("Content-Type"):
                headers["Content-Type"] = content_type
            client = http.client.HTTPConnection("127.0.0.1", target_port, timeout=5)
            try:
                client.request(method, self.path, body=body, headers=headers)
                upstream = client.getresponse()
                payload = upstream.read()
                self.send_response(upstream.status)
                for key in ("Content-Type",):
                    if value := upstream.getheader(key):
                        self.send_header(key, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            finally:
                client.close()

        def do_GET(self) -> None:
            self._forward("GET")

        def do_POST(self) -> None:
            self._forward("POST")

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERT, CERT.with_suffix(".key"))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.unit
def test_secret_scanner_passes_repo_and_flags_leaks() -> None:
    assert scan_repo(ROOT) == []
    assert scan_file(".env.app", b"KEY=value\n")
    assert scan_file("extra.key", b"data")
    assert scan_file("config.py", b"NETPASSPORT_RATE_SECRET=abcdef0123456789\n")
    assert scan_file("pem.txt", b"-----BEGIN " + b"PRIVATE KEY-----\n")
    assert scan_file(
        "db.py",
        b"postgresql+psycopg://netpassport:" + b"realpass123@db:5432/netpassport",
    )


@pytest.mark.integration
@pytest.mark.parametrize("valid_pin", [True, False])
def test_windows_verifier_checks_every_local_probe_listener(valid_pin: bool) -> None:
    result = subprocess.run(
        [
            POWERSHELL,
            "-NoProfile",
            "-File",
            "scripts/verify-deploy.ps1",
            "-ProbeHost",
            "127.0.0.1",
            "-ConfigPort",
            "18000",
            "-Fingerprint",
            fingerprint(CERT) if valid_pin else "0" * 64,
            "-Python",
            sys.executable,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == (0 if valid_pin else 1), result.stdout + result.stderr
    assert result.stdout.count("TCP echo") == 8
    assert result.stdout.count("UDP echo") == 4
    assert "UDP DNS" in result.stdout
    assert result.stdout.count("FAIL") == (0 if valid_pin else 2)
    assert "TLS SHA-256" in result.stdout


@pytest.mark.integration
def test_windows_verifier_checks_https_api_health_and_upload(
    backend: Backend,
) -> None:
    with tls_proxy(backend.port) as tls_port:
        api_url = f"https://127.0.0.1:{tls_port}"
        command = [
            POWERSHELL,
            "-NoProfile",
            "-File",
            "scripts/verify-deploy.ps1",
            "-ProbeHost",
            "127.0.0.1",
            "-ConfigPort",
            "18000",
            "-Fingerprint",
            fingerprint(CERT),
            "-ApiUrl",
            api_url,
            "-Python",
            sys.executable,
        ]
        trusted = subprocess.run(
            command,
            cwd=ROOT,
            env={**os.environ, "SSL_CERT_FILE": str(CERT)},
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert trusted.returncode == 0, trusted.stdout + trusted.stderr
        assert "API health" in trusted.stdout
        assert "API upload" in trusted.stdout
        assert "Accepted test upload (" in trusted.stdout
        assert "FAIL" not in trusted.stdout
        assert backend.counts()["scans"] == 1

        untrusted_env = {k: v for k, v in os.environ.items() if k != "SSL_CERT_FILE"}
        untrusted = subprocess.run(
            command,
            cwd=ROOT,
            env=untrusted_env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert untrusted.returncode == 1
        failed_rows = [
            line for line in untrusted.stdout.splitlines() if "  FAIL  " in line
        ]
        assert len(failed_rows) == 2


@pytest.mark.integration
def test_probe_production_compose_resolves_to_probe_only() -> None:
    env = {
        **os.environ,
        "NETPASSPORT_PROBE_BIND": "192.0.2.10",
        "NETPASSPORT_NETWORK_SALT": secrets.token_hex(32),
    }
    services_output = subprocess.check_output(
        [
            "docker",
            "compose",
            "-f",
            "docker-compose.yml",
            "-f",
            "compose.production.yml",
            "config",
            "--services",
        ],
        cwd=ROOT,
        env=env,
        text=True,
        timeout=25,
    )
    assert services_output.splitlines() == ["probe"]

    output = subprocess.check_output(
        [
            "docker",
            "compose",
            "-f",
            "docker-compose.yml",
            "-f",
            "compose.production.yml",
            "config",
            "--format",
            "json",
        ],
        cwd=ROOT,
        env=env,
        text=True,
        timeout=25,
    )
    probe = json.loads(output)["services"]["probe"]
    ports = probe["ports"]
    expected = {
        *(("tcp", n) for n in (22, 25, 80, 443, 465, 587, 993, 8000, 8080, 8443)),
        *(("udp", n) for n in (53, 443, 3478, 5000)),
    }
    assert {(row["protocol"], row["target"]) for row in ports} == expected
    assert all(int(row["published"]) == row["target"] for row in ports)
    assert all(row["host_ip"] == "192.0.2.10" for row in ports)
    assert probe["environment"]["PROBE_PORT_OFFSET"] == "0"
    assert "NETPASSPORT_NETWORK_SALT" in probe["environment"]
    assert probe["restart"] == "unless-stopped"


@pytest.mark.integration
def test_app_compose_resolves_to_private_backend_and_caddy_ports() -> None:
    env = {
        **os.environ,
        "NETPASSPORT_APP_HOST": "app.example.net",
        "NETPASSPORT_PROBE_URL": "http://probe.example.net:8000",
        "NETPASSPORT_POSTGRES_PASSWORD": secrets.token_hex(32),
        "NETPASSPORT_REDIS_PASSWORD": secrets.token_hex(32),
        "NETPASSPORT_RATE_SECRET": secrets.token_hex(32),
    }
    output = subprocess.check_output(
        [
            "docker",
            "compose",
            "-f",
            "docker-compose.app.yml",
            "config",
            "--format",
            "json",
        ],
        cwd=ROOT,
        env=env,
        text=True,
        timeout=25,
    )
    services = json.loads(output)["services"]
    assert set(services) == {
        "postgres",
        "redis",
        "migrate",
        "api",
        "worker",
        "web",
        "caddy",
    }
    for name in ("postgres", "redis", "api", "worker", "web", "migrate"):
        assert not services[name].get("ports")
    caddy_ports = {
        (row["protocol"], str(row["published"]), row["target"])
        for row in services["caddy"]["ports"]
    }
    assert caddy_ports == {("tcp", "80", 80), ("tcp", "443", 443)}
    assert services["web"]["environment"]["NETPASSPORT_APP_HOST"] == "app.example.net"
    assert (
        services["api"]["environment"]["NETPASSPORT_PROBE_URL"]
        == "http://probe.example.net:8000"
    )
    for name in ("postgres", "redis", "api", "worker", "web", "caddy"):
        assert services[name]["restart"] == "unless-stopped"
    assert services["migrate"]["restart"] == "no"
