import asyncio
import json
import statistics
import sys
from collections.abc import Awaitable, Callable
from time import perf_counter

from pydantic import JsonValue

from netpassport.models import CheckResult, Status
from netpassport.runner import Check
from netpassport.transport import (
    HTTP_PATH,
    HttpResponse,
    ProbeTarget,
    request,
    udp_echo_samples,
)
from netpassport.windows import (
    CommandResult,
    default_gateway,
    parse_wifi,
    ping_replied,
    run_command,
)

Samples = Callable[[str, int, int], Awaitable[list[float | None]]]
Request = Callable[[ProbeTarget, HTTP_PATH, bytes | None], Awaitable[HttpResponse]]
Command = Callable[..., Awaitable[CommandResult]]
PACKETS = 50
UPLOAD = b"\0" * (128 * 1024)
CAPTIVE_MARKER = "captive-v1"


def threshold(value: float | None, warn: float, fail: float) -> Status:
    if value is None:
        return "skip"
    if value >= fail:
        return "fail"
    if value >= warn:
        return "warn"
    return "ok"


class UdpQualityCheck(Check):
    name = "udp_quality"
    module = "M1"
    timeout = 5.0
    exclusive = True

    def __init__(
        self, host: str, port: int | None, samples: Samples = udp_echo_samples
    ) -> None:
        self.host = host
        self.port = port
        self.samples = samples

    async def run(self) -> CheckResult:
        if self.port is None:
            return CheckResult(
                status="skip", error="No UDP port advertised by the probe."
            )
        samples = await self.samples(self.host, self.port, PACKETS)
        if len(samples) != PACKETS:
            raise ValueError("Unexpected UDP sample count")
        received = [sample for sample in samples if sample is not None]
        lost = (PACKETS - len(received)) * 100 / PACKETS
        latency = statistics.median(received) if received else None
        jitter = (
            statistics.mean(
                abs(curr - prev) for prev, curr in zip(received, received[1:])
            )
            if len(received) > 1
            else None
        )
        loss_status = threshold(lost, 2, 10)
        latency_status = threshold(latency, 150, 600)
        jitter_status = threshold(jitter, 30, 75)
        statuses = {loss_status, latency_status, jitter_status}
        status: Status = (
            "fail" if "fail" in statuses else "warn" if "warn" in statuses else "ok"
        )
        return CheckResult(
            status=status,
            value={
                "packets_sent": PACKETS,
                "packets_received": len(received),
                "loss_pct": round(lost, 2),
                "latency_ms": round(latency, 2) if latency is not None else None,
                "jitter_ms": round(jitter, 2) if jitter is not None else None,
                "loss_status": loss_status,
                "latency_status": latency_status,
                "jitter_status": jitter_status,
            },
        )


class ThroughputCheck(Check):
    name = "upload_throughput"
    module = "M1"
    timeout = 10.0

    def __init__(self, target: ProbeTarget, http: Request = request) -> None:
        self.target = target
        self.http = http

    async def run(self) -> CheckResult:
        started = perf_counter()
        response = await self.http(self.target, "/v1/probe/echo", UPLOAD)
        elapsed = perf_counter() - started
        if response.status != 200:
            return CheckResult(
                status="fail", error="Probe did not accept the throughput sample."
            )
        if json.loads(response.body) != {"size": len(UPLOAD)}:
            return CheckResult(
                status="fail", error="Probe returned an unexpected sample size."
            )
        mbps = len(UPLOAD) * 8 / max(elapsed, 1e-6) / 1_000_000
        return CheckResult(
            status="ok", value={"upload_mbps": round(mbps, 2), "bytes": len(UPLOAD)}
        )


class CaptivePortalCheck(Check):
    name = "captive_portal"
    module = "M2"
    timeout = 5.0

    def __init__(self, target: ProbeTarget, http: Request = request) -> None:
        self.target = target
        self.http = http

    async def run(self) -> CheckResult:
        try:
            response = await self.http(self.target, "/v1/probe/captive", None)
        except (
            OSError,
            asyncio.IncompleteReadError,
            asyncio.LimitOverrunError,
            ValueError,
        ):
            return CheckResult(
                status="warn", error="Could not verify the captive portal endpoint."
            )
        value: dict[str, JsonValue] = {"http_status": response.status}
        if (
            response.status == 204
            and response.headers.get("x-netpassport-probe") == CAPTIVE_MARKER
            and not response.body
            and "content-length" not in response.headers
            and "transfer-encoding" not in response.headers
        ):
            return CheckResult(status="ok", value=value)
        if response.status == 404 or response.status >= 500:
            return CheckResult(
                status="warn", value=value, error="Probe endpoint unavailable."
            )
        return CheckResult(
            status="fail",
            value=value,
            error="Possible captive portal or HTTP interception.",
        )


class GatewayCheck(Check):
    name = "gateway_reachability"
    module = "M2"
    timeout = 5.0

    def __init__(
        self, command: Command = run_command, platform: str = sys.platform
    ) -> None:
        self.command = command
        self.platform = platform

    async def run(self) -> CheckResult:
        if self.platform != "win32":
            return CheckResult(
                status="skip", error="Gateway check uses Windows commands."
            )
        routes = await self.command("route.exe", "print", "-4")
        if routes.code:
            return CheckResult(
                status="warn", error="Could not read the Windows routing table."
            )
        gateway = default_gateway(routes.output)
        if gateway is None:
            return CheckResult(status="skip", error="No IPv4 default gateway found.")
        response = await self.command(
            "ping.exe", "-4", "-n", "1", "-w", "1200", gateway
        )
        reachable = response.code == 0 and ping_replied(response.output)
        return CheckResult(
            status="ok" if reachable else "fail",
            value={"reachable": reachable},
            error=None if reachable else "Default gateway did not reply.",
        )


class WifiCheck(Check):
    name = "wifi"
    module = "M2"
    timeout = 5.0

    def __init__(
        self, command: Command = run_command, platform: str = sys.platform
    ) -> None:
        self.command = command
        self.platform = platform

    async def run(self) -> CheckResult:
        if self.platform != "win32":
            return CheckResult(
                status="skip", error="Wi-Fi check uses Windows commands."
            )
        response = await self.command("netsh.exe", "wlan", "show", "interfaces")
        if response.code != 0 and "location permission" in response.output.lower():
            return CheckResult(
                status="skip", error="Windows location permission is unavailable."
            )
        details = parse_wifi(response.output) if response.code == 0 else None
        if details is None:
            return CheckResult(
                status="skip", error="No connected Wi-Fi interface reported."
            )
        return CheckResult(
            status="ok",
            value={
                "band_ghz": details.band_ghz,
                "channel": details.channel,
                "signal_pct": details.signal_pct,
            },
        )
