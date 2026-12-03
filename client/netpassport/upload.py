import asyncio
import hashlib
import hmac
import http.client
import json
import os
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from time import sleep
from typing import Literal
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

from pydantic import JsonValue

from netpassport.history import PendingUpload
from netpassport.models import ScanReport
from netpassport.transport import ProbeTarget
from netpassport.upload_preview import build_asn_upload_payload
from netpassport.upload_schema import (
    MAX_SCAN_BYTES,
    METRICS,
    Asn,
    ScanUpload,
    UploadedCheck,
    valid_hop,
    valid_metric,
)
from netpassport.windows import default_gateway, run_command

BACKOFF = (0.25, 0.5, 1.0)
DEFAULT_API = "http://127.0.0.1:8000"
SLUG = re.compile(r"[A-Za-z0-9_-]{16}")
MAX_RESPONSE = 16_384
SALT = re.compile(r"[0-9a-fA-F]{64}")


@dataclass(frozen=True)
class NetworkIdentity:
    ssid: str | None = field(default=None, repr=False)
    gateway_mac: str | None = field(default=None, repr=False)


def connected_ssid(output: str) -> str | None:
    for interface in re.split(r"(?im)^[ \t]*Name[ \t]*:", output):
        if not re.search(
            r"(?im)^[ \t]*State[ \t]*:[ \t]*connected[ \t]*\r?$", interface
        ):
            continue
        match = re.search(r"(?im)^[ \t]*SSID[ \t]*:[ \t]*([^\r\n]+)", interface)
        if match is not None and match[1].strip():
            return match[1].strip()
    return None


async def read_network_identity() -> NetworkIdentity:
    if sys.platform != "win32":
        return NetworkIdentity()
    ssid = None
    gateway_mac = None
    try:
        async with asyncio.timeout(2):
            wlan, routes = await asyncio.gather(
                run_command("netsh.exe", "wlan", "show", "interfaces"),
                run_command("route.exe", "print", "-4"),
            )
            ssid = connected_ssid(wlan.output) if wlan.code == 0 else None
            gateway = default_gateway(routes.output) if routes.code == 0 else None
            if gateway is not None:
                neighbors = await run_command("arp.exe", "-a", gateway)
                if neighbors.code == 0:
                    match = re.search(
                        rf"(?im)^[ \t]*{re.escape(gateway)}[ \t]+"
                        r"((?:[0-9a-f]{2}[-:]){5}[0-9a-f]{2})\b",
                        neighbors.output,
                    )
                    if match is not None:
                        gateway_mac = match[1].lower().replace("-", "").replace(":", "")
    except (OSError, TimeoutError):
        pass
    return NetworkIdentity(ssid, gateway_mac)


def deployment_salt() -> bytes | None:
    override = os.environ.get("NETPASSPORT_NETWORK_SALT")
    if override is None:
        return None
    if SALT.fullmatch(override) is None:
        raise ValueError(
            "NETPASSPORT_NETWORK_SALT must contain 64 hexadecimal characters."
        )
    return bytes.fromhex(override)


def network_key(salt: bytes, identity: NetworkIdentity, asn: Asn, scan_id: UUID) -> str:
    fallback = (
        str(scan_id) if identity.ssid is None and identity.gateway_mac is None else None
    )
    material = json.dumps(
        [1, asn, identity.ssid, identity.gateway_mac, fallback]
    ).encode()
    return hmac.new(salt, material, hashlib.sha256).hexdigest()


def sanitized_hops(value: JsonValue) -> JsonValue:
    if not isinstance(value, list):
        return None
    hops: list[JsonValue] = []
    for hop in value[:30]:
        if isinstance(hop, dict):
            sanitized = {key: hop[key] for key in ("hop", "rtt_ms") if key in hop}
            if valid_hop(sanitized):
                hops.append(sanitized)
    return hops


def build_upload_payload(
    report: ScanReport, salt: bytes, identity: NetworkIdentity, label: str | None = None
) -> ScanUpload:
    asn = build_asn_upload_payload(report)["asn"]
    if label and identity.ssid and label.strip().casefold() == identity.ssid.casefold():
        raise ValueError("Choose a label distinct from the Wi-Fi network name.")
    checks: list[UploadedCheck] = []
    for entry in report.checks:
        spec = METRICS.get(entry.name)
        if spec is None or spec[0] != entry.module:
            continue
        metrics: dict[str, JsonValue] = {}
        for key, value in entry.value.items():
            if key not in spec[1]:
                continue
            if key == "hops":
                value = sanitized_hops(value)
            if valid_metric(key, value):
                metrics[key] = value
        checks.append(
            UploadedCheck(
                name=entry.name, module=entry.module, status=entry.status, value=metrics
            )
        )
    return ScanUpload(
        scan_id=report.scan_id,
        created_at=report.created_at,
        duration_ms=report.duration_ms,
        network_key=network_key(salt, identity, asn, report.scan_id),
        asn=asn,
        label=label,
        checks=checks,
    )


def api_base(value: str) -> str:
    try:
        address = urlsplit(value.strip())
        if (
            address.scheme not in {"http", "https"}
            or not address.hostname
            or address.username is not None
            or address.password is not None
            or address.query
            or address.fragment
            or not re.fullmatch(r"(?:/[A-Za-z0-9_~.-]+)*/?", address.path)
            or any(part in {".", ".."} for part in address.path.split("/"))
            or any(ord(character) < 33 for character in value.strip())
        ):
            raise ValueError
        port = address.port
        if port == 0:
            raise ValueError
        host = ProbeTarget.from_host(address.hostname, port).host
        netloc = f"[{host}]" if ":" in host else host
        if port is not None and port != (443 if address.scheme == "https" else 80):
            netloc = f"{netloc}:{port}"
        return urlunsplit((address.scheme, netloc, address.path.rstrip("/"), "", ""))
    except ValueError:
        raise ValueError("Enter an HTTP or HTTPS API base URL.") from None


@dataclass(frozen=True)
class UploadReply:
    status: int
    body: bytes
    retry_after: int = 0


@dataclass(frozen=True)
class UploadOutcome:
    status: Literal["queued", "uploaded", "rejected"]
    report_url: str | None = None
    error: str | None = None


def post_scan(job: PendingUpload) -> UploadReply:
    location = urlsplit(job.api_url)
    assert location.hostname is not None
    connection_type = (
        http.client.HTTPSConnection
        if location.scheme == "https"
        else http.client.HTTPConnection
    )
    with_connection = connection_type(location.hostname, location.port, timeout=3)
    try:
        body = job.payload.encode()
        if len(body) > MAX_SCAN_BYTES:
            return UploadReply(413, b"")
        with_connection.request(
            "POST",
            location.path + "/v1/scans",
            body,
            {"Content-Type": "application/json"},
        )
        response = with_connection.getresponse()
        delay = (response.getheader("Retry-After") or "").strip()
        seconds = (
            int(delay)
            if delay.isascii() and delay.isdecimal() and len(delay) <= 6
            else 0
        )
        return UploadReply(response.status, response.read(MAX_RESPONSE + 1), seconds)
    finally:
        with_connection.close()


def try_upload(
    job: PendingUpload,
    send: Callable[[PendingUpload], UploadReply] = post_scan,
    pause: Callable[[float], None] = sleep,
) -> UploadOutcome:
    last_error = "Backend unavailable."
    retry_after = 0
    for delay in (0.0, *BACKOFF):
        if retry_after > BACKOFF[-1]:
            break
        wait = max(delay, retry_after)
        if wait:
            pause(wait)
        retry_after = 0
        try:
            response = send(job)
        except (OSError, http.client.HTTPException):
            last_error = "Backend unavailable."
            continue
        if response.status in {200, 202}:
            if len(response.body) <= MAX_RESPONSE:
                try:
                    data = json.loads(response.body)
                except ValueError:
                    data = None
                slug = data.get("slug") if isinstance(data, dict) else None
                if isinstance(slug, str) and SLUG.fullmatch(slug):
                    return UploadOutcome("uploaded", f"{job.api_url}/v1/reports/{slug}")
            last_error = "Backend returned an invalid report response."
        elif response.status in {408, 425, 429} or response.status >= 500:
            last_error = f"Backend returned HTTP {response.status}."
            retry_after = response.retry_after
        else:
            return UploadOutcome(
                "rejected", error=f"Backend returned HTTP {response.status}."
            )
    return UploadOutcome("queued", error=last_error)
