import asyncio
import ipaddress
import re
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum

from netpassport.transport import ProbeTarget
from netpassport.windows import ping_replied

MAX_DF_PAYLOAD = 65_500
IPV4_ICMP_OVERHEAD = 28
PING_ATTEMPTS = 3

FRAGMENTED = re.compile(
    r"(?:fragment[^\r\n]*\bDF\b|\bDF\b[^\r\n]*fragment)", re.IGNORECASE
)
UNREACHABLE = re.compile(r"(?:\bunreachable\b|\bnicht\s+erreichbar\b)", re.IGNORECASE)
PING_TIMEOUT = re.compile(
    r"(?:\btimed\s*out\b|Zeitüberschreitung|tiempo\s+de\s+espera\s+agotado)",
    re.IGNORECASE,
)
HOP_LINE = re.compile(r"^\s*(\d{1,3})\s+(.+)$")
RTT = re.compile(r"\s*(\*|(<\s*)?(\d+(?:[.,]\d+)?)\s*ms)(?=\s|$)", re.IGNORECASE)

NO_ADDRESS = {
    socket.EAI_NONAME,
    socket.EAI_NODATA,
    getattr(socket, "EAI_ADDRFAMILY", socket.EAI_NONAME),
}


class PingState(StrEnum):
    REPLY = "reply"
    FRAGMENTED = "fragmented"
    TIMEOUT = "timeout"
    UNREACHABLE = "unreachable"
    UNKNOWN = "unrecognized_output"


def parse_df_ping(output: str) -> PingState:
    if ping_replied(output):
        return PingState.REPLY
    if FRAGMENTED.search(output):
        return PingState.FRAGMENTED
    if UNREACHABLE.search(output):
        return PingState.UNREACHABLE
    if PING_TIMEOUT.search(output):
        return PingState.TIMEOUT
    return PingState.UNKNOWN


@dataclass(frozen=True)
class MtuResult:
    confirmed_payload: int | None
    exact: bool
    state: PingState


async def find_mtu(ping: Callable[[int], Awaitable[PingState]]) -> MtuResult:
    async def settled(payload: int) -> PingState:
        # One lost packet looks the same as a path that drops this size.
        state = await ping(payload)
        for _ in range(PING_ATTEMPTS - 1):
            if state != PingState.TIMEOUT:
                break
            state = await ping(payload)
        return state

    lower = 32
    baseline = await settled(lower)
    if baseline != PingState.REPLY:
        return MtuResult(None, False, baseline)
    upper = MAX_DF_PAYLOAD + 1
    while upper - lower > 1:
        payload = (lower + upper) // 2
        state = await settled(payload)
        if state == PingState.REPLY:
            lower = payload
        elif state == PingState.FRAGMENTED:
            upper = payload
        else:
            return MtuResult(lower, False, state)
    return MtuResult(lower, lower < MAX_DF_PAYLOAD, PingState.REPLY)


@dataclass(frozen=True)
class Hop:
    number: int
    rtts_ms: tuple[float | None, ...]


@dataclass(frozen=True)
class Trace:
    hops: list[Hop]
    reached: bool


def address_without_scope(
    value: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value.strip("[]").split("%", 1)[0])
    except ValueError:
        return None


def parse_trace(output: str, target: str) -> Trace:
    destination = address_without_scope(target)
    hops: list[Hop] = []
    reached = False
    for line in output.splitlines():
        match = HOP_LINE.match(line)
        if match is None:
            continue
        number = int(match[1])
        rest = match[2]
        times: list[float | None] = []
        while len(times) < 3 and (timing := RTT.match(rest)) is not None:
            if timing[1] == "*":
                times.append(None)
            else:
                ms = float(timing[3].replace(",", "."))
                times.append(ms / 2 if timing[2] else ms)
            rest = rest[timing.end() :]
        unreachable = UNREACHABLE.search(rest) is not None
        if not times and not unreachable:
            continue
        hops.append(Hop(number, tuple(times + [None] * (3 - len(times)))))
        if (
            not unreachable
            and destination is not None
            and any(time is not None for time in times)
            and any(
                address_without_scope(token) == destination for token in rest.split()
            )
        ):
            reached = True
    return Trace(hops, reached)


async def probe_address(
    target: ProbeTarget, family: socket.AddressFamily
) -> str | None:
    if target.address is not None:
        address = address_without_scope(target.address)
        version = 4 if family == socket.AF_INET else 6
        if address is not None and address.version == version:
            return target.address
    loop = asyncio.get_running_loop()
    try:
        resolved = await loop.getaddrinfo(
            target.host, target.port, family=family, type=socket.SOCK_STREAM
        )
    except socket.gaierror as error:
        if error.errno in NO_ADDRESS:
            return None
        raise
    for _, _, _, _, sockaddr in resolved:
        host = sockaddr[0]
        if isinstance(host, str):
            if len(sockaddr) == 4 and sockaddr[3]:
                return f"{host}%{sockaddr[3]}"
            return host
    return None
