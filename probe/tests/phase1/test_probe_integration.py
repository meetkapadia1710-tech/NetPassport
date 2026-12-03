import hashlib
import http.client
import ipaddress
import json
import socket
import ssl
import struct
import subprocess
from collections.abc import Iterator
from pathlib import Path
from time import monotonic
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[3]
HOST = "127.0.0.1"
NORMAL = 10000
CHAOS = 20000
pytestmark = pytest.mark.integration


def compose(*args: str, timeout: int = 15) -> None:
    result = subprocess.run(
        ["docker", "compose", "--profile", "test", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.fixture(scope="module")
def chaos_service() -> Iterator[int]:
    try:
        compose("up", "-d", "--wait", "--wait-timeout", "30", "probe-chaos", timeout=45)
        yield CHAOS
    finally:
        compose("rm", "--stop", "--force", "probe-chaos")


def http_json(port: int, method: str, path: str, body: bytes | None = None) -> Any:
    conn = http.client.HTTPConnection(HOST, port, timeout=3)
    try:
        conn.request(method, path, body=body)
        response = conn.getresponse()
        assert response.status == 200
        assert response.getheader("Content-Type") == "application/json"
        return json.loads(response.read())
    finally:
        conn.close()


def tcp_echo(port: int, message: bytes) -> bytes:
    with (
        socket.create_connection((HOST, port), timeout=3) as client,
        client.makefile("rb") as rx,
    ):
        client.sendall(message)
        return rx.read(len(message))


def datagram(port: int, message: bytes) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.connect((HOST, port))
        client.send(message)
        return client.recv(65536)


def tls_fingerprint(port: int) -> str:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection((HOST, port), timeout=3) as connection,
        context.wrap_socket(connection, server_hostname="localhost") as tls,
    ):
        certificate = tls.getpeercert(binary_form=True)
        assert certificate is not None
        return hashlib.sha256(certificate).hexdigest()


def dns_query(port: int, labels: tuple[str, ...], qtype: int) -> tuple[int, str | None]:
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels)
    request = struct.pack("!6H", 0xBABE, 0x0100, 1, 0, 0, 0)
    request += question + b"\x00" + struct.pack("!HH", qtype, 1)
    reply = datagram(port, request)
    ident, flags, questions, answers, authority, additional = struct.unpack_from(
        "!6H", reply
    )
    assert ident == 0xBABE and flags & 0x8000
    assert (questions, authority, additional) == (1, 0, 0)
    assert reply[12 : len(request)] == request[12:]
    ip = None
    if answers:
        assert answers == 1
        header = struct.Struct("!HHHIH")
        record = header.unpack_from(reply, len(request))
        assert record == (0xC00C, qtype, 1, 60, 4 if qtype == 1 else 16)
        address = reply[len(request) + header.size :]
        assert len(address) == record[-1]
        ip = str(ipaddress.ip_address(address))
    return flags & 0xF, ip


@pytest.mark.parametrize("port", [22, 25, 80, 443, 465, 587, 993, 8080])
def test_tcp_echo_on_each_port(port: int) -> None:
    message = bytes(range(256)) * 32
    assert tcp_echo(NORMAL + port, message) == message


@pytest.mark.parametrize("port", [53, 443, 3478, 5000])
def test_udp_echo_on_each_port(port: int) -> None:
    message = b"netpassport\x00udp\xffecho"
    assert datagram(NORMAL + port, message) == message


@pytest.mark.parametrize("size", [0, 1400])
def test_http_echo_request_size(size: int) -> None:
    assert http_json(18000, "POST", "/v1/probe/echo", b"x" * size) == {"size": size}


def test_config_and_fixed_tls_fingerprint() -> None:
    config = http_json(18000, "GET", "/v1/probe/config")
    assert config["tcp_ports"] == [
        10022,
        10025,
        10080,
        10443,
        10465,
        10587,
        10993,
        18080,
    ]
    assert config["udp_ports"] == [10053, 10443, 13478, 15000]
    assert config["dns_port"] == 10053
    assert config["http_port"] == 18000
    assert config["tls_port"] == 18443
    assert config["tls_fingerprint_sha256"] == tls_fingerprint(18443)
    assert config["dns_records"]["probe.netpassport.test"]["A"] == "192.0.2.42"


@pytest.mark.parametrize(
    ("name", "qtype", "expected"),
    [
        ("probe", 1, (0, "192.0.2.42")),
        ("probe", 28, (0, "2001:db8::42")),
        ("echo", 1, (0, "198.51.100.42")),
        ("unknown", 1, (3, None)),
    ],
)
def test_clean_dns_record_set(
    name: str, qtype: int, expected: tuple[int, str | None]
) -> None:
    assert dns_query(10053, (name, "netpassport", "test"), qtype) == expected


def test_refuse_resets_connection(chaos_service: int) -> None:
    # Use the probe's network namespace so forwarding cannot translate the TCP RST.
    script = f"""
import socket

with socket.create_connection(("127.0.0.1", {chaos_service + 22}), timeout=2) as client:
    try:
        client.sendall(b"probe")
        client.recv(16)
    except ConnectionResetError:
        pass
    else:
        raise AssertionError("Expected a TCP reset")
"""
    compose("exec", "-T", "probe-chaos", "python", "-c", script)


def test_blackhole_accepts_but_never_replies(chaos_service: int) -> None:
    with socket.create_connection((HOST, chaos_service + 25), timeout=2) as client:
        client.sendall(b"probe")
        client.settimeout(0.3)
        with pytest.raises(TimeoutError):
            client.recv(16)


def test_delay_applies_to_echo(chaos_service: int) -> None:
    started = monotonic()
    assert tcp_echo(chaos_service + 80, b"delayed") == b"delayed"
    assert monotonic() - started >= 0.24


def test_total_udp_drop_does_not_affect_tcp(chaos_service: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(0.3)
        client.connect((HOST, chaos_service + 443))
        client.send(b"probe")
        with pytest.raises(TimeoutError):
            client.recv(16)
    assert tcp_echo(chaos_service + 443, b"tcp works") == b"tcp works"


def test_partial_udp_drop_matches_configured_rate(chaos_service: int) -> None:
    sent = {struct.pack("!I", seq) for seq in range(400)}
    received: set[bytes] = set()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
        client.settimeout(0.4)
        client.connect((HOST, chaos_service + 5000))
        for payload in sent:
            client.send(payload)
        while True:
            try:
                payload = client.recv(16)
            except TimeoutError:
                break
            assert payload not in received
            received.add(payload)
    assert received <= sent
    assert 1 - len(received) / len(sent) == pytest.approx(0.35, abs=0.12)


def test_wrong_tls_cert_keeps_expected_fingerprint(chaos_service: int) -> None:
    clean = tls_fingerprint(18443)
    wrong = tls_fingerprint(chaos_service + 8443)
    config = http_json(chaos_service + 8000, "GET", "/v1/probe/config")
    assert config["tls_fingerprint_sha256"] == clean
    assert wrong != clean


def test_dns_tamper_changes_wire_answer_only(chaos_service: int) -> None:
    labels = ("probe", "netpassport", "test")
    assert dns_query(chaos_service + 53, labels, 1) == (0, "203.0.113.99")
    config = http_json(chaos_service + 8000, "GET", "/v1/probe/config")
    assert config["dns_records"]["probe.netpassport.test"]["A"] == "192.0.2.42"
