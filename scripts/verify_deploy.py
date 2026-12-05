import argparse
import hashlib
import http.client
import json
import re
import secrets
import socket
import ssl
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from typing import Any
from urllib.parse import urlsplit

TIMEOUT = 5.0
FINGERPRINT = re.compile(r"[a-fA-F0-9]{64}")
SLUG = re.compile(r"[A-Za-z0-9_-]{16}")


def port(value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        raise ValueError("Invalid advertised port")
    return value


def parse_https_url(value: str) -> tuple[str, int, str]:
    raw = value.strip()
    parts = urlsplit(raw)
    try:
        parsed_port = parts.port
    except ValueError as error:
        raise ValueError("Invalid HTTPS API URL port") from error
    if (
        parts.scheme.lower() != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or parsed_port == 0
        or not re.fullmatch(r"(?:/[A-Za-z0-9_~.-]+)*/?", parts.path)
        or any(part in {".", ".."} for part in parts.path.split("/"))
        or any(ord(ch) < 33 for ch in raw)
    ):
        raise ValueError("--api-url must be an https:// origin URL")
    return parts.hostname, parsed_port or 443, parts.path.rstrip("/")


def echo_tcp(host: str, destination: int) -> str:
    data = secrets.token_bytes(24)
    with socket.create_connection((host, destination), TIMEOUT) as connection:
        connection.sendall(data)
        with connection.makefile("rb") as reader:
            if reader.read(len(data)) != data:
                raise ValueError("TCP echo did not match")
    return "Echo matched"


def udp_exchange(host: str, destination: int, data: bytes) -> bytes:
    family, kind, protocol, _, peer = socket.getaddrinfo(
        host, destination, type=socket.SOCK_DGRAM
    )[0]
    with socket.socket(family, kind, protocol) as connection:
        connection.settimeout(TIMEOUT)
        connection.connect(peer)
        connection.send(data)
        return connection.recv(512)


def echo_udp(host: str, destination: int) -> str:
    # The prefix distinguishes this probe from DNS, QUIC, and STUN messages.
    data = b"NP\x80\0" + secrets.token_bytes(16)
    if udp_exchange(host, destination, data) != data:
        raise ValueError("UDP echo did not match")
    return "Echo matched"


def dns_reply(host: str, destination: int, zone: object) -> str:
    if not isinstance(zone, str) or len(zone) > 225:
        raise ValueError("Invalid advertised DNS zone")
    labels = f"probe.{zone}".split(".")
    if not all(re.fullmatch(r"[A-Za-z0-9-]{1,63}", label) for label in labels):
        raise ValueError("Invalid advertised DNS zone")
    query_id = secrets.token_bytes(2)
    name = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels)
    packet = query_id + b"\0\0\0\1\0\0\0\0\0\0" + name + b"\0\0\1\0\1"
    reply = udp_exchange(host, destination, packet)
    if (
        len(reply) < 12
        or reply[:2] != query_id
        or not reply[2] & 0x80
        or reply[3] & 0x0F
        or reply[6:8] == b"\0\0"
    ):
        raise ValueError("Expected a successful DNS answer")
    return "DNS answer received"


def tls(host: str, destination: int, expected: str) -> str:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, destination), TIMEOUT) as connection:
        with context.wrap_socket(connection, server_hostname=host) as session:
            certificate = session.getpeercert(binary_form=True)
    if certificate is None:
        raise ValueError("No TLS certificate received")
    actual = hashlib.sha256(certificate).hexdigest()
    if actual != expected:
        raise ValueError(f"SHA-256 mismatch ({actual})")
    return "SHA-256 matched trusted fingerprint"


def config(host: str, destination: int) -> dict[str, Any]:
    connection = http.client.HTTPConnection(host, destination, timeout=TIMEOUT)
    try:
        connection.request("GET", "/v1/probe/config")
        response = connection.getresponse()
        data = response.read(16385)
        if response.status != 200 or len(data) > 16384:
            raise ValueError("Probe configuration unavailable or oversized")
        value = json.loads(data)
        if not isinstance(value, dict):
            raise ValueError("Invalid probe configuration")
        return dict(value)
    finally:
        connection.close()


def https_request(
    host: str,
    destination: int,
    method: str,
    path: str,
    body: bytes | None = None,
) -> tuple[int, bytes]:
    context = ssl.create_default_context()
    connection = http.client.HTTPSConnection(
        host, destination, timeout=TIMEOUT, context=context
    )
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read(16385)
        if len(data) > 16384:
            raise ValueError("API response oversized")
        return response.status, data
    finally:
        connection.close()


def api_health(host: str, destination: int, base_path: str) -> str:
    status, data = https_request(host, destination, "GET", f"{base_path}/healthz")
    if status != 200:
        raise ValueError(f"HTTPS health returned HTTP {status}")
    payload = json.loads(data)
    if payload != {"status": "ok"}:
        raise ValueError("Unexpected HTTPS health payload")
    return "HTTPS health endpoint returned ok"


def api_upload(host: str, destination: int, base_path: str) -> str:
    scan_id = str(uuid.uuid4())
    network_key = hashlib.sha256(f"netpassport-verify:{scan_id}".encode()).hexdigest()
    body = json.dumps(
        {
            "scan_id": scan_id,
            "created_at": datetime.now(UTC).isoformat(),
            "duration_ms": 0,
            "network_key": network_key,
            "asn": "unknown",
            "checks": [{"name": "tcp_443", "module": "M4", "status": "ok"}],
        }
    ).encode("utf-8")
    status, data = https_request(
        host, destination, "POST", f"{base_path}/v1/scans", body
    )
    if status not in {200, 202}:
        raise ValueError(f"HTTPS test upload returned HTTP {status}")
    accepted = json.loads(data)
    slug = accepted.get("slug") if isinstance(accepted, dict) else None
    if not isinstance(slug, str) or SLUG.fullmatch(slug) is None:
        raise ValueError("HTTPS test upload returned an invalid report slug")
    report_status, report_data = https_request(
        host, destination, "GET", f"{base_path}/v1/reports/{slug}"
    )
    if report_status != 200:
        raise ValueError(f"HTTPS report lookup returned HTTP {report_status}")
    report = json.loads(report_data)
    if not isinstance(report, dict) or report.get("scan_id") != scan_id:
        raise ValueError("HTTPS report scan_id mismatch")
    return f"Accepted test upload ({slug})"


def advertised(document: dict[str, Any], name: str) -> set[int]:
    values = document.get(name)
    if not isinstance(values, list) or not values or len(values) > 128:
        raise ValueError(f"Missing or invalid {name}")
    return {port(value) for value in values}


def verify(
    host: str,
    config_port: int,
    expected: str,
    api_target: tuple[str, int, str] | None = None,
) -> int:
    print(f"{'Check':<14} {'Port':>5}  {'Result':<6}  Details", flush=True)

    def check(name: str, destination: int, operation: Callable[[], str]) -> bool:
        try:
            detail = operation()
        except (OSError, ValueError, http.client.HTTPException) as error:
            print(f"{name:<14} {destination:>5}  FAIL    {error}", flush=True)
            return False
        print(f"{name:<14} {destination:>5}  PASS    {detail}", flush=True)
        return True

    results: list[bool] = []
    try:
        document = config(host, config_port)
        tcp_ports = advertised(document, "tcp_ports")
        udp_ports = advertised(document, "udp_ports")
        dns_port = port(document.get("dns_port"))
        http_port = port(document.get("http_port"))
        tls_port = port(document.get("tls_port"))
    except (OSError, ValueError, http.client.HTTPException) as error:
        print(f"{'HTTP config':<14} {config_port:>5}  FAIL    {error}", flush=True)
        results.append(False)
    else:

        def metadata() -> str:
            fingerprint = document.get("tls_fingerprint_sha256")
            if not isinstance(fingerprint, str) or fingerprint.lower() != expected:
                raise ValueError(
                    "Advertised fingerprint differs from the trusted value"
                )
            return "Metadata and trusted fingerprint matched"

        results.append(check("HTTP config", config_port, metadata))
        if http_port != config_port:

            def advertised_http() -> str:
                if config(host, http_port) != document:
                    raise ValueError("Advertised HTTP port returned different metadata")
                return "Metadata matched"

            results.append(check("HTTP config", http_port, advertised_http))
        for destination in sorted(tcp_ports):
            results.append(
                check("TCP echo", destination, partial(echo_tcp, host, destination))
            )
        for destination in sorted(udp_ports):
            results.append(
                check("UDP echo", destination, partial(echo_udp, host, destination))
            )
        results.append(
            check(
                "UDP DNS",
                dns_port,
                lambda: dns_reply(host, dns_port, document.get("dns_zone")),
            )
        )
        results.append(
            check("TLS SHA-256", tls_port, lambda: tls(host, tls_port, expected))
        )

    if api_target is not None:
        api_host, api_port, api_path = api_target
        results.append(
            check(
                "API health",
                api_port,
                lambda: api_health(api_host, api_port, api_path),
            )
        )
        results.append(
            check(
                "API upload",
                api_port,
                lambda: api_upload(api_host, api_port, api_path),
            )
        )
    return int(not all(results))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify an owned NetPassport probe and optional HTTPS API."
    )
    parser.add_argument("--host", required=True)
    parser.add_argument("--config-port", type=int, default=8000)
    parser.add_argument("--fingerprint", required=True)
    parser.add_argument("--api-url")
    args = parser.parse_args()
    if not FINGERPRINT.fullmatch(args.fingerprint):
        parser.error("--fingerprint must be 64 hexadecimal characters")
    api_target = None
    if args.api_url is not None:
        try:
            api_target = parse_https_url(args.api_url)
        except ValueError as error:
            parser.error(str(error))
    return verify(
        args.host, port(args.config_port), args.fingerprint.lower(), api_target
    )


if __name__ == "__main__":
    raise SystemExit(main())
