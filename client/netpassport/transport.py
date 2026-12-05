import asyncio
import hashlib
import http.client
import ipaddress
import re
import secrets
import ssl
from contextlib import suppress
from dataclasses import dataclass
from time import perf_counter
from typing import Annotated, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, Field

HTTP_PATH = Literal[
    "/v1/probe/config",
    "/v1/probe/echo",
    "/v1/probe/captive",
    "/v1/probe/asn",
    "/v1/probe/network-key",
]
Port = Annotated[int, Field(strict=True, ge=1, le=65535)]
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I | re.ASCII)
FINGERPRINT_HEX = re.compile(r"[0-9a-fA-F]{64}")
DEFAULT_API = "http://127.0.0.1:8000"
DEFAULT_PROBE = "http://127.0.0.1:18000"
HTTP_HEADER_LIMIT = 8192
HTTP_BODY_LIMIT = 16384


def is_loopback_host(host: str) -> bool:
    cleaned = host.strip()
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return cleaned.removesuffix(".").lower() == "localhost"


def validate_host(value: str) -> tuple[str, bool]:
    host = value.strip()
    if (
        not host.isascii()
        or not host.isprintable()
        or any(ch.isspace() for ch in host)
    ):
        raise ValueError("Enter a probe hostname or IP address.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not all(
            DNS_LABEL.fullmatch(label)
            for label in host.removesuffix(".").split(".")
        ):
            raise ValueError("Enter a probe hostname or IP address.") from None
        return host, host.removesuffix(".").lower() == "localhost"
    if isinstance(ip, ipaddress.IPv6Address) and ip.scope_id:
        if re.fullmatch(r"[a-zA-Z0-9_.-]+", ip.scope_id) is None:
            raise ValueError("Invalid IPv6 scope.")
    return host, ip.is_loopback


def api_base(value: str) -> str:
    raw = value.strip()
    try:
        address = urlsplit(raw)
        port = address.port
        if (
            address.scheme not in {"http", "https"}
            or not address.hostname
            or address.username is not None
            or address.password is not None
            or address.query
            or address.fragment
            or port == 0
            or not re.fullmatch(r"(?:/[A-Za-z0-9_~.-]+)*/?", address.path)
            or any(part in {".", ".."} for part in address.path.split("/"))
            or any(ord(character) < 33 for character in raw)
        ):
            raise ValueError
        host, loopback = validate_host(address.hostname)
    except ValueError:
        raise ValueError(
            "Enter an https:// API base URL "
            "(http:// is allowed only for localhost or 127.0.0.1)."
        ) from None
    if address.scheme == "http" and not loopback:
        raise ValueError(
            "Plain http:// API base URLs are allowed only for localhost or 127.0.0.1."
        )
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != (443 if address.scheme == "https" else 80):
        netloc = f"{netloc}:{port}"
    return urlunsplit((address.scheme, netloc, address.path.rstrip("/"), "", ""))


@dataclass(frozen=True)
class ProbeTarget:
    host: str
    port: int
    address: str | None = None

    @property
    def is_loopback(self) -> bool:
        return is_loopback_host(self.host)

    @classmethod
    def from_host(cls, value: str, port: int | None) -> "ProbeTarget":
        raw = value.strip()
        url_port: int | None = None
        from_url = "://" in raw
        if from_url:
            address = urlsplit(raw)
            try:
                url_port = address.port
            except ValueError:
                raise ValueError(
                    "Enter a probe hostname, IP address, or loopback http:// URL."
                ) from None
            if (
                address.scheme.lower() != "http"
                or not address.hostname
                or address.username is not None
                or address.password is not None
                or address.query
                or address.fragment
                or address.path not in {"", "/"}
                or url_port == 0
                or any(ord(ch) < 33 for ch in raw)
            ):
                raise ValueError(
                    "Enter a probe hostname, IP address, or loopback http:// URL."
                )
            host, loopback = validate_host(address.hostname)
            if not loopback:
                raise ValueError(
                    "Plain http:// probe URLs are allowed only for "
                    "localhost or 127.0.0.1."
                )
        else:
            host, loopback = validate_host(raw)
        resolved_port = (
            port
            if port is not None
            else (url_port if url_port is not None else (18000 if loopback else 8000))
        )
        return cls(host, resolved_port)


class ProbeSettings(BaseModel):
    udp_ports: list[Port]
    tcp_ports: list[Port] = Field(default_factory=list)
    port_offset: int = Field(default=0, ge=0, le=65534, strict=True)
    http_port: Port | None = None
    tls_port: Port | None = None
    tls_fingerprint_sha256: str | None = None
    dns_port: Port | None = None
    dns_zone: str | None = None
    dns_records: dict[str, dict[str, str]] = Field(default_factory=dict)

    def advertised_port(self, logical_port: int, *, udp: bool = False) -> int | None:
        actual = logical_port + self.port_offset
        ports = self.udp_ports if udp else self.tcp_ports
        return actual if actual in ports else None

    def trusted_fingerprint(self) -> str | None:
        if (
            self.tls_fingerprint_sha256 is not None
            and FINGERPRINT_HEX.fullmatch(self.tls_fingerprint_sha256)
        ):
            return self.tls_fingerprint_sha256.lower()
        return None


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    peer_host: str | None = None


async def request(
    target: ProbeTarget, path: HTTP_PATH, body: bytes | None = None
) -> HttpResponse:
    reader, writer = await asyncio.open_connection(
        target.address or target.host,
        target.port,
        limit=HTTP_HEADER_LIMIT,
        happy_eyeballs_delay=0.25,
    )
    try:
        method = "GET" if body is None else "POST"
        host = f"[{target.host}]" if ":" in target.host else target.host
        length_header = f"Content-Length: {len(body)}\r\n" if body is not None else ""
        head = (
            f"{method} {path} HTTP/1.1\r\nHost: {host}:{target.port}\r\n"
            f"Connection: close\r\n{length_header}\r\n"
        )
        writer.write(head.encode("ascii"))
        if body:
            writer.write(body)
        await writer.drain()
        raw_headers = await reader.readuntil(b"\r\n\r\n")
        status_line, *header_lines = raw_headers[:-4].decode("iso-8859-1").split("\r\n")
        match = re.fullmatch(r"HTTP/1\.[01] ([1-5][0-9]{2})(?: .*)?", status_line)
        if match is None:
            raise ValueError("Invalid HTTP status")
        status = int(match[1])
        headers: dict[str, str] = {}
        for line in header_lines:
            name, value = line.split(":", maxsplit=1)
            lower = name.lower()
            if lower in {"content-length", "transfer-encoding", "x-netpassport-probe"}:
                if lower in headers:
                    raise ValueError("Duplicate probe response header")
            headers[lower] = value.strip()
        data = b""
        if status == 200 and path != "/v1/probe/captive":
            length = headers.get("content-length", "")
            if (
                not length.isascii()
                or not length.isdecimal()
                or "transfer-encoding" in headers
            ):
                raise ValueError("Invalid probe response length")
            size = int(length)
            if size > HTTP_BODY_LIMIT:
                raise ValueError("Probe response too large")
            data = await reader.readexactly(size)
        elif status == 204 and path == "/v1/probe/captive":
            data = await reader.read(1)
        peer = writer.get_extra_info("peername")
        peer_host = (
            peer[0] if isinstance(peer, tuple) and isinstance(peer[0], str) else None
        )
        if peer_host is not None and len(peer) == 4 and peer[3]:
            peer_host += f"%{peer[3]}"
        return HttpResponse(status, headers, data, peer_host)
    finally:
        writer.close()
        with suppress(ConnectionError):
            await writer.wait_closed()


async def discover(target: ProbeTarget) -> tuple[ProbeSettings, str] | None:
    try:
        async with asyncio.timeout(3):
            response = await request(target, "/v1/probe/config")
        if response.status == 200 and response.peer_host is not None:
            # Never trust a TLS fingerprint fetched over plain HTTP from the probe.
            settings = ProbeSettings.model_validate_json(response.body).model_copy(
                update={"tls_fingerprint_sha256": None}
            )
            return settings, response.peer_host
    except (
        OSError,
        ValueError,
        asyncio.IncompleteReadError,
        asyncio.LimitOverrunError,
    ):
        return None
    return None


def _fetch_api_probe_config_sync(api_url: str) -> ProbeSettings | None:
    origin = api_base(api_url)
    location = urlsplit(origin)
    assert location.hostname is not None
    if location.scheme == "https":
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(
            location.hostname,
            location.port,
            timeout=3,
            context=ssl.create_default_context(),
        )
    else:
        connection = http.client.HTTPConnection(
            location.hostname, location.port, timeout=3
        )
    try:
        connection.request("GET", location.path + "/v1/probe/config")
        response = connection.getresponse()
        data = response.read(HTTP_BODY_LIMIT + 1)
        if response.status != 200 or len(data) > HTTP_BODY_LIMIT:
            return None
        return ProbeSettings.model_validate_json(data)
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        connection.close()


async def fetch_api_probe_config(api_url: str) -> ProbeSettings | None:
    try:
        async with asyncio.timeout(4):
            return await asyncio.to_thread(_fetch_api_probe_config_sync, api_url)
    except (OSError, ValueError, TimeoutError):
        return None


class EchoProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.pending: dict[bytes, asyncio.Future[float]] = {}

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        future = self.pending.get(data)
        if future is not None and not future.done():
            future.set_result(perf_counter())


async def udp_echo_samples(host: str, port: int, count: int) -> list[float | None]:
    loop = asyncio.get_running_loop()
    protocol = EchoProtocol()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: protocol, remote_addr=(host, port)
    )
    prefix = b"NP\x80\0" + secrets.token_bytes(8)

    async def measure(
        payload: bytes, future: asyncio.Future[float], started: float
    ) -> float | None:
        try:
            received = await asyncio.wait_for(future, 0.75)
            return (received - started) * 1000
        except TimeoutError:
            return None
        finally:
            protocol.pending.pop(payload)

    try:
        async with asyncio.TaskGroup() as group:
            tasks = []
            for index in range(count):
                if index:
                    # Relative pacing avoids replaying overdue timers in a burst.
                    await asyncio.sleep(0.02)
                payload = prefix + index.to_bytes(2)
                future: asyncio.Future[float] = loop.create_future()
                protocol.pending[payload] = future
                started = perf_counter()
                transport.sendto(payload)
                tasks.append(group.create_task(measure(payload, future, started)))
        return [task.result() for task in tasks]
    finally:
        transport.close()


class DatagramReply(asyncio.DatagramProtocol):
    def __init__(self, answer: asyncio.Future[bytes]) -> None:
        self.answer = answer

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.answer.done():
            self.answer.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.answer.done():
            self.answer.set_exception(exc)


async def exchange_udp(host: str, port: int, payload: bytes) -> bytes:
    loop = asyncio.get_running_loop()
    answer: asyncio.Future[bytes] = loop.create_future()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: DatagramReply(answer), remote_addr=(host, port)
    )
    try:
        transport.sendto(payload)
        return await answer
    finally:
        transport.close()


async def tls_fingerprint(host: str, port: int) -> str:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    _, writer = await asyncio.open_connection(
        host, port, ssl=context, server_hostname=host
    )
    try:
        connection = writer.get_extra_info("ssl_object")
        if not isinstance(connection, ssl.SSLObject):
            raise ValueError("Missing TLS connection")
        cert = connection.getpeercert(binary_form=True)
        if cert is None:
            raise ValueError("Missing TLS peer certificate")
        return hashlib.sha256(cert).hexdigest()
    finally:
        writer.close()
        with suppress(ConnectionError):
            await writer.wait_closed()
