import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from time import monotonic

import pytest

from probe.service import CERT, FIXTURE_FINGERPRINTS, fingerprint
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
def test_local_ports_avoid_the_range_used_for_temporary_connections() -> None:
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    published = re.findall(r'- "127\.0\.0\.1:(\d+):\d+(/udp)?"', compose)
    assert len(published) == compose.count('- "127.0.0.1:') > 0
    assert len(set(published)) == len(published)
    # Linux starts at 32768 and Windows at 49152. A port in that range can already
    # be taken when a test container starts.
    assert max(int(port) for port, _ in published) < 32768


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
    assert probe["environment"]["NETPASSPORT_ENV"] == "production"
    assert probe["environment"]["PROBE_PORT_OFFSET"] == "0"
    assert (
        probe["environment"]["PROBE_TLS_CERT_FILE"]
        == "/var/lib/netpassport/probe-tls.pem"
    )
    assert (
        probe["environment"]["PROBE_TLS_KEY_FILE"]
        == "/var/lib/netpassport/probe-tls.key"
    )
    assert "NETPASSPORT_NETWORK_SALT" in probe["environment"]
    assert probe["build"]["target"] == "production"
    assert any(
        mount["target"] == "/var/lib/netpassport"
        for mount in probe.get("volumes", [])
    )
    assert not any(
        "certs" in str(mount.get("source", ""))
        for mount in probe.get("volumes", [])
    )
    assert probe["restart"] == "unless-stopped"


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.integration
def test_production_probe_starts_with_generated_cert_and_excludes_fixtures(
    tmp_path: Path,
) -> None:
    image_id = subprocess.check_output(
        ["docker", "build", "--target", "production", "-q", "./probe"],
        cwd=ROOT,
        text=True,
        timeout=60,
    ).strip()
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "python",
            image_id,
            "-c",
            "from pathlib import Path; assert not Path('/app/probe/certs').exists()",
        ],
        cwd=ROOT,
        check=True,
        timeout=20,
    )

    tcp_port = _free_tcp_port()
    http_port = _free_tcp_port()
    tls_port = _free_tcp_port()
    udp_port = _free_udp_port()
    dns_port = _free_udp_port()
    cert_file = tmp_path / "probe-tls.pem"
    key_file = tmp_path / "probe-tls.key"
    env = {
        **os.environ,
        "NETPASSPORT_ENV": "production",
        "PROBE_HOST": "127.0.0.1",
        "PROBE_TCP_PORTS": str(tcp_port),
        "PROBE_UDP_PORTS": str(udp_port),
        "PROBE_DNS_PORT": str(dns_port),
        "PROBE_HTTP_PORT": str(http_port),
        "PROBE_TLS_PORT": str(tls_port),
        "PROBE_TLS_CERT_FILE": str(cert_file),
        "PROBE_TLS_KEY_FILE": str(key_file),
        "NETPASSPORT_NETWORK_SALT": secrets.token_hex(32),
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", "probe"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = monotonic() + 15
        config_data: dict[str, object] | None = None
        while monotonic() < deadline:
            if proc.poll() is not None:
                _, err = proc.communicate(timeout=2)
                pytest.fail(f"Production probe exited early: {err}")
            try:
                conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=1)
                try:
                    conn.request("GET", "/v1/probe/config")
                    resp = conn.getresponse()
                    if resp.status == 200:
                        config_data = json.loads(resp.read())
                        break
                finally:
                    conn.close()
            except OSError:
                threading.Event().wait(0.1)
        assert config_data is not None
        expected_fp = fingerprint(cert_file)
        assert expected_fp not in FIXTURE_FINGERPRINTS
        assert config_data["tls_fingerprint_sha256"] == expected_fp

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", tls_port), timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls_sock:
                peer_der = tls_sock.getpeercert(binary_form=True)
        assert peer_der is not None
        assert hashlib.sha256(peer_der).hexdigest() == expected_fp
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


@pytest.mark.integration
def test_app_compose_resolves_to_private_backend_and_caddy_ports() -> None:
    env = {
        **os.environ,
        "NETPASSPORT_APP_HOST": "app.example.net",
        "NETPASSPORT_PROBE_URL": "http://probe.example.net:8000",
        "NETPASSPORT_PROBE_FINGERPRINT": "ab" * 32,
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
    assert (
        services["api"]["environment"]["NETPASSPORT_PROBE_FINGERPRINT"] == "ab" * 32
    )
    unpinned = subprocess.run(
        ["docker", "compose", "-f", "docker-compose.app.yml", "config", "--quiet"],
        cwd=ROOT,
        env={**env, "NETPASSPORT_PROBE_FINGERPRINT": ""},
        capture_output=True,
        text=True,
        timeout=25,
        check=False,
    )
    assert unpinned.returncode != 0
    assert "Set the probe TLS SHA-256 fingerprint" in unpinned.stderr
    for name in ("postgres", "redis", "api", "worker", "web", "caddy"):
        assert services[name]["restart"] == "unless-stopped"
    assert services["migrate"]["restart"] == "no"
