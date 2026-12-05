import asyncio
import json
import socket
import ssl
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from netpassport.app_wire import RecordType
from netpassport.m5 import query_probe
from netpassport.models import CheckEntry
from netpassport.runner import run_scan
from netpassport.scan import scan_probe, transport_application_checks
from netpassport.transport import (
    DEFAULT_API,
    ProbeTarget,
    discover,
    fetch_api_probe_config,
)
from probe.service import CERT, WRONG_CERT, fingerprint

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[3]
HOST = "127.0.0.1"
ZONE = "netpassport.test"


@pytest.fixture(scope="module")
def chaos_port() -> Iterator[int]:
    def compose(*args: str, timeout: int) -> None:
        result = subprocess.run(
            ["docker", "compose", "--profile", "test", *args],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        assert result.returncode == 0, result.stdout + result.stderr

    try:
        compose("up", "-d", "--wait", "--wait-timeout", "30", "probe-chaos", timeout=45)
        yield 28000
    finally:
        compose("rm", "--stop", "--force", "probe-chaos", timeout=15)


async def run_checks(port: int, only: set[str] | None = None) -> dict[str, CheckEntry]:
    target = ProbeTarget(HOST, port)
    discovery = await discover(target)
    assert discovery is not None
    settings, address = discovery
    api_settings = await fetch_api_probe_config(DEFAULT_API)
    assert api_settings is not None
    expected_fingerprint = api_settings.trusted_fingerprint()
    assert expected_fingerprint is not None

    async def controlled_resolver(name: str, kind: RecordType) -> frozenset[str]:
        answer = await query_probe(HOST, 10053, name, kind)
        assert answer.rcode in {0, 3}
        return answer.addresses

    checks = transport_application_checks(
        replace(target, address=address),
        settings,
        ZONE,
        controlled_resolver,
        expected_fingerprint=expected_fingerprint,
    )
    selected = (
        checks if only is None else [check for check in checks if check.name in only]
    )
    report = await run_scan(selected)
    return {check.name: check for check in report.checks}


def test_clean_probe_every_m4_and_m5_check_passes() -> None:
    entries = asyncio.run(run_checks(18000))
    assert len(entries) == 16
    failures = {
        name: entry.model_dump()
        for name, entry in entries.items()
        if entry.status != "ok"
    }
    assert failures == {}
    assert entries["quic"].value == {"version_negotiation": True}
    assert entries["stun"].value == {"family": "IPv4"}
    assert entries["dns"].value == {"records_checked": 3, "nxdomain": True}
    assert entries["dns_system"].value == {"records_checked": 3, "nxdomain": True}
    assert HOST not in entries["stun"].model_dump_json()


def test_port_22_refuse(chaos_port: int) -> None:
    result = asyncio.run(run_checks(chaos_port, {"tcp_22"}))["tcp_22"]
    assert result.status == "fail"
    assert result.value == {"reason": "refused"}


def test_port_25_blackhole(chaos_port: int) -> None:
    result = asyncio.run(run_checks(chaos_port, {"tcp_25"}))["tcp_25"]
    assert result.status == "fail"
    assert result.value == {"reason": "timeout"}


def test_udp_443_drops_quic_and_leaves_tcp_443_working(chaos_port: int) -> None:
    entries = asyncio.run(run_checks(chaos_port, {"quic", "tcp_443"}))
    assert entries["quic"].status == "fail"
    assert entries["quic"].value == {"reason": "timeout"}
    assert entries["tcp_443"].status == "ok"


def test_wrong_cert_fails_tls(chaos_port: int) -> None:
    result = asyncio.run(run_checks(chaos_port, {"tls_interception"}))[
        "tls_interception"
    ]
    assert result.status == "fail"
    assert result.value == {"reason": "fingerprint_mismatch"}


def test_dns_tamper_fails(chaos_port: int) -> None:
    result = asyncio.run(run_checks(chaos_port, {"dns"}))["dns"]
    assert result.status == "fail"
    assert result.value == {"reason": "unexpected_dns_answer"}


@contextmanager
def https_config_server(
    payload: bytes | None, *, status: int = 200
) -> Iterator[int]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != "/v1/probe/config" or payload is None:
                self.send_response(status if payload is not None else 503)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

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


@contextmanager
def tampered_http_probe(wrong_tls_port: int) -> Iterator[int]:
    body = json.dumps(
        {
            "port_offset": 0,
            "tcp_ports": [],
            "udp_ports": [],
            "http_port": 0,
            "tls_port": wrong_tls_port,
            "tls_fingerprint_sha256": fingerprint(WRONG_CERT),
        }
    ).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/v1/probe/config":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@contextmanager
def wrong_cert_tls_listener() -> Iterator[int]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(WRONG_CERT, WRONG_CERT.with_suffix(".key"))
    sock = socket.create_server(("127.0.0.1", 0))
    stop = threading.Event()

    def serve() -> None:
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                with context.wrap_socket(conn, server_side=True) as wrapped:
                    wrapped.recv(1)
            except OSError:
                pass
            finally:
                conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield sock.getsockname()[1]
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=5)


def test_tampered_plain_http_config_cannot_make_wrong_cert_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(CERT))
    with wrong_cert_tls_listener() as wrong_tls_port:
        trusted_payload = json.dumps(
            {
                "port_offset": 0,
                "tcp_ports": [],
                "udp_ports": [],
                "http_port": 18000,
                "tls_port": wrong_tls_port,
                "tls_fingerprint_sha256": fingerprint(CERT),
            }
        ).encode("utf-8")
        with (
            tampered_http_probe(wrong_tls_port) as tampered_port,
            https_config_server(trusted_payload) as https_port,
        ):
            report = asyncio.run(
                scan_probe(
                    ProbeTarget("127.0.0.1", tampered_port),
                    api_url=f"https://127.0.0.1:{https_port}",
                )
            )
            checks = {entry.name: entry for entry in report.checks}
            assert checks["tls_interception"].status == "fail"
            assert checks["tls_interception"].value == {
                "reason": "fingerprint_mismatch"
            }

            # When HTTPS config fails, tampered plain HTTP still cannot turn TLS ok.
            monkeypatch.delenv("SSL_CERT_FILE", raising=False)
            unverified = asyncio.run(
                scan_probe(
                    ProbeTarget("127.0.0.1", tampered_port),
                    api_url=f"https://127.0.0.1:{https_port}",
                )
            )
            unverified_checks = {entry.name: entry for entry in unverified.checks}
            assert unverified_checks["tls_interception"].status == "skip"
            assert "cannot verify" in (
                unverified_checks["tls_interception"].error or ""
            )


def test_https_config_failure_gives_skip_not_ok(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SSL_CERT_FILE", str(CERT))
    with https_config_server(None, status=503) as https_port:
        report = asyncio.run(
            scan_probe(
                ProbeTarget("127.0.0.1", 18000),
                api_url=f"https://127.0.0.1:{https_port}",
            )
        )
    checks = {entry.name: entry for entry in report.checks}
    assert checks["tls_interception"].status == "skip"
    assert "cannot verify" in (checks["tls_interception"].error or "")


def test_localhost_dev_fetches_config_from_local_api() -> None:
    report = asyncio.run(scan_probe(ProbeTarget("127.0.0.1", 18000)))
    checks = {entry.name: entry for entry in report.checks}
    assert checks["tls_interception"].status == "ok"
    assert checks["tls_interception"].value == {"fingerprint_matches": True}
