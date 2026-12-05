import asyncio
import errno
import socket
import sys
from contextlib import suppress
from time import perf_counter
from typing import Annotated, Literal

from pydantic import BaseModel, Field, JsonValue

from netpassport.checks import Command, Request
from netpassport.models import CheckResult
from netpassport.network_paths import (
    IPV4_ICMP_OVERHEAD,
    NO_ADDRESS,
    PingState,
    find_mtu,
    parse_df_ping,
    parse_trace,
    probe_address,
)
from netpassport.runner import Check
from netpassport.transport import ProbeTarget, request
from netpassport.windows import run_command

UNSUPPORTED_FAMILY = {errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, 10043, 10047}
NO_LOCAL_ROUTE = {errno.EADDRNOTAVAIL, errno.ENETUNREACH, 10049, 10051}
NO_LOCAL_ROUTE_WINERROR = {1231, 10049, 10051}
UNSUPPORTED_FAMILY_WINERROR = {10043, 10047}


class AsnResponse(BaseModel):
    asn: Annotated[int, Field(strict=True, gt=0, lt=4_294_967_295)] | Literal["unknown"]
    asn_name: Annotated[str, Field(min_length=1, max_length=256)] | None
    country: Annotated[str, Field(pattern=r"^[A-Z]{2}$")] | None


class AsnCheck(Check):
    name = "asn"
    module = "M3"
    timeout = 5.0

    def __init__(self, target: ProbeTarget, http: Request = request) -> None:
        self.target = target
        self.http = http

    async def run(self) -> CheckResult:
        try:
            async with asyncio.timeout(4):
                response = await self.http(self.target, "/v1/probe/asn", None)
                if response.status == 200:
                    result = AsnResponse.model_validate_json(response.body)
                    if result.asn != "unknown" and result.asn_name and result.country:
                        return CheckResult(
                            status="ok",
                            value={
                                "asn": result.asn,
                                "asn_name": result.asn_name,
                                "country": result.country,
                            },
                        )
        except (
            OSError,
            ValueError,
            asyncio.IncompleteReadError,
            asyncio.LimitOverrunError,
        ):
            return self.unknown()
        return self.unknown()

    @staticmethod
    def unknown() -> CheckResult:
        return CheckResult(
            status="skip", value={"asn": "unknown"}, error="ASN unavailable."
        )


class IPReachabilityCheck(Check):
    module = "M3"
    timeout = 5.0

    def __init__(self, target: ProbeTarget, version: Literal[4, 6]) -> None:
        self.target = target
        self.version = version
        self.family = socket.AF_INET if version == 4 else socket.AF_INET6
        self.name = f"ipv{version}_reachability"

    async def run(self) -> CheckResult:
        if self.version == 6 and not socket.has_ipv6:
            return CheckResult(
                status="skip", error="IPv6 is unavailable on this device."
            )
        try:
            started = perf_counter()
            _, writer = await asyncio.open_connection(
                self.target.host,
                self.target.port,
                family=self.family,
                happy_eyeballs_delay=0.25,
            )
            elapsed_ms = (perf_counter() - started) * 1000
        except OSError as error:
            winerror = getattr(error, "winerror", None)
            if isinstance(error, socket.gaierror) and error.errno in NO_ADDRESS:
                return CheckResult(
                    status="skip", error=f"Probe has no IPv{self.version} address."
                )
            if (
                error.errno in UNSUPPORTED_FAMILY
                or winerror in UNSUPPORTED_FAMILY_WINERROR
                or (
                    self.version == 6
                    and (
                        error.errno in NO_LOCAL_ROUTE
                        or winerror in NO_LOCAL_ROUTE_WINERROR
                    )
                )
            ):
                return CheckResult(
                    status="skip", error=f"IPv{self.version} is unavailable."
                )
            if (
                self.version == 6
                and isinstance(error, ConnectionRefusedError)
                and self.target.host.removesuffix(".").lower() == "localhost"
                and await self._ipv4_loopback_responds()
            ):
                return CheckResult(
                    status="skip", error="Probe has no IPv6 address."
                )
            return CheckResult(
                status="fail",
                error=f"Could not reach the probe over IPv{self.version}.",
            )
        writer.close()
        with suppress(ConnectionError):
            await writer.wait_closed()
        return CheckResult(
            status="ok", value={"reachable": True, "connect_ms": round(elapsed_ms, 2)}
        )

    async def _ipv4_loopback_responds(self) -> bool:
        try:
            _, writer = await asyncio.open_connection(
                "127.0.0.1", self.target.port, family=socket.AF_INET
            )
        except OSError:
            return False
        writer.close()
        with suppress(ConnectionError):
            await writer.wait_closed()
        return True


class PathMtuCheck(Check):
    name = "path_mtu"
    module = "M3"
    timeout = 22.0

    def __init__(
        self,
        target: ProbeTarget,
        command: Command = run_command,
        platform: str = sys.platform,
    ) -> None:
        self.target = target
        self.command = command
        self.platform = platform

    async def run(self) -> CheckResult:
        if self.platform != "win32":
            return CheckResult(
                status="skip", error="Path MTU check uses Windows DF ping."
            )
        address = await probe_address(self.target, socket.AF_INET)
        if address is None:
            return CheckResult(
                status="skip", error="Probe has no IPv4 address for DF ping."
            )

        async def df_ping(size: int) -> PingState:
            result = await self.command(
                "ping.exe", "-4", "-n", "1", "-w", "700", "-f", "-l", str(size), address
            )
            return parse_df_ping(result.output)

        mtu = await find_mtu(df_ping)
        payload = mtu.confirmed_payload
        if mtu.exact and payload is not None:
            return CheckResult(
                status="ok",
                value={
                    "max_payload_bytes": payload,
                    "likely_mtu_bytes": payload + IPV4_ICMP_OVERHEAD,
                },
            )
        if mtu.state == PingState.REPLY:
            # The probe accepted the largest sample Windows can send. The
            # measurement is a confirmed lower bound on a healthy path.
            return CheckResult(
                status="ok",
                value={
                    "confirmed_payload_bytes": payload,
                    "ping_state": mtu.state.value,
                },
            )
        if mtu.state == PingState.FRAGMENTED:
            error = "Even the baseline payload triggered a fragmentation response."
        else:
            error = "Path MTU could not be confirmed from the ping responses."
        return CheckResult(
            status="warn",
            value={"confirmed_payload_bytes": payload, "ping_state": mtu.state.value},
            error=error,
        )


class TracerouteCheck(Check):
    name = "traceroute"
    module = "M3"
    timeout = 22.0

    def __init__(
        self,
        target: ProbeTarget,
        command: Command = run_command,
        platform: str = sys.platform,
    ) -> None:
        self.target = target
        self.command = command
        self.platform = platform

    async def run(self) -> CheckResult:
        if self.platform != "win32":
            return CheckResult(
                status="skip", error="Traceroute check uses Windows tracert."
            )
        address = await probe_address(self.target, socket.AF_INET)
        version = "-4"
        if address is None and socket.has_ipv6:
            address = await probe_address(self.target, socket.AF_INET6)
            version = "-6"
        if address is None:
            return CheckResult(status="skip", error="No probe address for traceroute.")
        result = await self.command(
            "tracert.exe", "-d", version, "-h", "12", "-w", "400", address
        )
        trace = parse_trace(result.output, address)
        hops: list[JsonValue] = [
            {"hop": hop.number, "rtt_ms": list(hop.rtts_ms)} for hop in trace.hops
        ]
        return CheckResult(
            status="ok" if trace.reached else "warn",
            value={"hops": hops, "destination_reached": trace.reached},
            error=None
            if trace.reached
            else "Traceroute did not reach the configured probe.",
        )
