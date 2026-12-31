import asyncio
import hashlib
import hmac
import http.client
import json
import re
import sys
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from time import sleep
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import JsonValue

from netpassport.history import PendingUpload
from netpassport.models import ScanReport
from netpassport.transport import (
    DEFAULT_API as DEFAULT_API,
)
from netpassport.transport import (
    ProbeTarget,
    request,
)
from netpassport.transport import (
    api_base as api_base,
)
from netpassport.upload_preview import build_asn_upload_payload
from netpassport.upload_schema import (
    MAX_SCAN_BYTES,
    METRICS,
    ScanUpload,
    UploadedCheck,
    delete_key,
    valid_hop,
    valid_metric,
)
from netpassport.windows import run_command

BACKOFF = (0.25, 0.5, 1.0)
SLUG = re.compile(r"[A-Za-z0-9_-]{16}")
MAX_RESPONSE = 16_384
SHARED_KEY = re.compile(r"[0-9a-f]{64}")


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


async def validate_public_label(
    label: str | None, *, platform: str = sys.platform
) -> None:
    if not label or platform != "win32":
        return
    try:
        async with asyncio.timeout(2):
            wlan = await run_command("netsh.exe", "wlan", "show", "interfaces")
    except (OSError, TimeoutError):
        return
    ssid = connected_ssid(wlan.output) if wlan.code == 0 else None
    if ssid and label.strip().casefold() == ssid.casefold():
        raise ValueError("Choose a label distinct from the Wi-Fi network name.")


async def probe_network_key(target: ProbeTarget) -> str | None:
    try:
        async with asyncio.timeout(4):
            response = await request(target, "/v1/probe/network-key")
        if response.status == 200:
            payload = json.loads(response.body)
            key = payload.get("network_key") if isinstance(payload, dict) else None
            if isinstance(key, str) and SHARED_KEY.fullmatch(key):
                return key
    except (
        OSError,
        ValueError,
        asyncio.IncompleteReadError,
        asyncio.LimitOverrunError,
    ):
        return None
    return None


def network_key(
    shared_key: str | None, salt: bytes | None, scan_id: UUID, *, private: bool = False
) -> str:
    if shared_key is not None and SHARED_KEY.fullmatch(shared_key) is None:
        raise ValueError("Invalid network key from probe.")
    if shared_key is not None and not private:
        return shared_key
    if salt is None:
        raise ValueError("An installation salt is required for this network key.")
    material = (
        b"netpassport/private/v1\0" + bytes.fromhex(shared_key)
        if shared_key is not None
        else b"netpassport/unresolved/v1\0" + scan_id.bytes
    )
    return hmac.new(salt, material, hashlib.sha256).hexdigest()


def delete_token(salt: bytes, scan_id: UUID) -> str:
    """The secret that deletes one scan. Only this installation can derive it."""
    material = b"netpassport/delete/v1\0" + scan_id.bytes
    return hmac.new(salt, material, hashlib.sha256).hexdigest()


def sanitized_hops(value: JsonValue) -> JsonValue:
    if not isinstance(value, list):
        return None
    hops: list[JsonValue] = []
    for hop in value[:30]:
        if isinstance(hop, dict):
            sanitized: dict[str, JsonValue] = {
                key: hop[key] for key in ("hop", "rtt_ms") if key in hop
            }
            if valid_hop(sanitized):
                hops.append(sanitized)
    return hops


def build_upload_payload(
    report: ScanReport,
    shared_key: str | None,
    salt: bytes | None,
    label: str | None = None,
    *,
    private: bool = False,
    delete_salt: bytes | None = None,
) -> ScanUpload:
    asn = build_asn_upload_payload(report)["asn"]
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
        network_key=network_key(shared_key, salt, report.scan_id, private=private),
        asn=asn,
        label=label,
        delete_key=(
            delete_key(delete_token(delete_salt, report.scan_id))
            if delete_salt is not None
            else None
        ),
        checks=checks,
    )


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


def connect(api_url: str) -> http.client.HTTPConnection:
    location = urlsplit(api_url)
    assert location.hostname is not None
    connection_type = (
        http.client.HTTPSConnection
        if location.scheme == "https"
        else http.client.HTTPConnection
    )
    return connection_type(location.hostname, location.port, timeout=3)


def post_scan(job: PendingUpload) -> UploadReply:
    body = job.payload.encode()
    if len(body) > MAX_SCAN_BYTES:
        return UploadReply(413, b"")
    with closing(connect(job.api_url)) as connection:
        connection.request(
            "POST",
            urlsplit(job.api_url).path + "/v1/scans",
            body,
            {"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        delay = (response.getheader("Retry-After") or "").strip()
        seconds = (
            int(delay)
            if delay.isascii() and delay.isdecimal() and len(delay) <= 6
            else 0
        )
        return UploadReply(response.status, response.read(MAX_RESPONSE + 1), seconds)


def delete_report(api_url: str, scan_id: UUID, salt: bytes) -> str | None:
    """Delete an uploaded report. Returns the reason if it could not be deleted."""
    try:
        with closing(connect(api_url)) as connection:
            connection.request(
                "DELETE",
                f"{urlsplit(api_url).path}/v1/scans/{scan_id}",
                headers={"Authorization": f"Bearer {delete_token(salt, scan_id)}"},
            )
            status = connection.getresponse().status
    except (OSError, http.client.HTTPException):
        return "Backend unavailable. Try again later."
    if status == 204:
        return None
    if status == 404:
        return (
            "The backend has no report that this installation can delete. "
            "It may already be gone."
        )
    return f"Backend returned HTTP {status}."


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
