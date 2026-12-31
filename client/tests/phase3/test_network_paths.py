import asyncio
from collections import Counter
from pathlib import Path

import pytest

from netpassport.m3 import PathMtuCheck, TracerouteCheck
from netpassport.network_paths import (
    MAX_DF_PAYLOAD,
    PING_ATTEMPTS,
    Hop,
    MtuResult,
    PingState,
    find_mtu,
    parse_df_ping,
    parse_trace,
)
from netpassport.transport import ProbeTarget
from netpassport.windows import CommandResult

pytestmark = pytest.mark.unit
FIXTURES = Path(__file__).with_name("fixtures")
PHASE2_FIXTURES = FIXTURES.parent.parent / "phase2" / "fixtures"
TARGET = ProbeTarget("192.0.2.45", 18000, "192.0.2.45")


def fixture(name: str, root: Path = FIXTURES) -> str:
    return (root / f"{name}.txt").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("name", "root", "expected"),
    [
        ("ping-ok", PHASE2_FIXTURES, PingState.REPLY),
        ("ping-unreachable", PHASE2_FIXTURES, PingState.UNREACHABLE),
        ("ping-fragmented", FIXTURES, PingState.FRAGMENTED),
        ("ping-de-fragmented", FIXTURES, PingState.FRAGMENTED),
        ("ping-timeout", FIXTURES, PingState.TIMEOUT),
    ],
)
def test_df_ping_fixtures(name: str, root: Path, expected: PingState) -> None:
    assert parse_df_ping(fixture(name, root)) == expected


def test_mtu_binary_search_returns_exact_payload() -> None:
    tested: list[int] = []

    async def ping(payload: int) -> PingState:
        tested.append(payload)
        return PingState.REPLY if payload <= 1400 else PingState.FRAGMENTED

    result = asyncio.run(find_mtu(ping))
    assert result == MtuResult(1400, True, PingState.REPLY)
    assert tested[0] == 32
    assert {1400, 1401} <= set(tested)
    assert len(tested) <= 17


def test_mtu_timeout_is_inconclusive() -> None:
    async def ping(payload: int) -> PingState:
        return PingState.REPLY if payload == 32 else PingState.TIMEOUT

    assert asyncio.run(find_mtu(ping)) == MtuResult(32, False, PingState.TIMEOUT)


def test_mtu_survives_lost_pings_at_every_size() -> None:
    attempts: Counter[int] = Counter()

    async def ping(payload: int) -> PingState:
        attempts[payload] += 1
        if payload > 1472:
            return PingState.FRAGMENTED
        if attempts[payload] < PING_ATTEMPTS:
            return PingState.TIMEOUT
        return PingState.REPLY

    assert asyncio.run(find_mtu(ping)) == MtuResult(1472, True, PingState.REPLY)


def test_mtu_gives_up_on_a_silent_probe_after_bounded_attempts() -> None:
    tested: list[int] = []

    async def ping(payload: int) -> PingState:
        tested.append(payload)
        return PingState.TIMEOUT

    assert asyncio.run(find_mtu(ping)) == MtuResult(None, False, PingState.TIMEOUT)
    assert tested == [32] * PING_ATTEMPTS


def test_mtu_unreachable_baseline_has_no_confirmed_payload() -> None:
    async def ping(payload: int) -> PingState:
        assert payload == 32
        return PingState.UNREACHABLE

    assert asyncio.run(find_mtu(ping)) == MtuResult(None, False, PingState.UNREACHABLE)


def test_mtu_cap_is_only_a_lower_bound() -> None:
    async def ping(payload: int) -> PingState:
        assert payload <= MAX_DF_PAYLOAD
        return PingState.REPLY

    assert asyncio.run(find_mtu(ping)) == MtuResult(
        MAX_DF_PAYLOAD, False, PingState.REPLY
    )


def test_mtu_check_uses_df_ping_and_adds_header_bytes() -> None:
    async def command(*args: str) -> CommandResult:
        assert args[:8] == ("ping.exe", "-4", "-n", "1", "-w", "700", "-f", "-l")
        assert args[-1] == "192.0.2.45"
        if int(args[8]) <= 1400:
            return CommandResult(0, fixture("ping-ok", PHASE2_FIXTURES))
        return CommandResult(1, fixture("ping-fragmented"))

    result = asyncio.run(PathMtuCheck(TARGET, command=command, platform="win32").run())
    assert result.status == "ok"
    assert result.value == {"max_payload_bytes": 1400, "likely_mtu_bytes": 1428}


def test_mtu_check_accepts_windows_payload_cap_as_a_lower_bound() -> None:
    async def command(*args: str) -> CommandResult:
        assert int(args[8]) <= MAX_DF_PAYLOAD
        return CommandResult(0, fixture("ping-ok", PHASE2_FIXTURES))

    result = asyncio.run(PathMtuCheck(TARGET, command=command, platform="win32").run())
    assert result.status == "ok"
    assert result.value == {
        "confirmed_payload_bytes": MAX_DF_PAYLOAD,
        "ping_state": "reply",
    }


def test_trace_partial_hops() -> None:
    trace = parse_trace(fixture("tracert-partial"), "192.0.2.45")
    assert trace.reached is False
    assert trace.hops == [
        Hop(1, (0.5, 0.5, 2.0)),
        Hop(2, (None, None, None)),
        Hop(3, (10.0, None, 15.0)),
        Hop(4, (None, 8.0, None)),
    ]


def test_trace_german_decimal_separator_and_ipv6() -> None:
    trace = parse_trace(fixture("tracert-de"), "2001:0db8:0:0:0:0:0:25")
    assert trace.reached
    assert trace.hops == [
        Hop(1, (0.5, 1.5, None)),
        Hop(2, (None, None, None)),
        Hop(3, (12.0, 14.0, None)),
    ]


def test_trace_reports_unreachable_even_when_the_address_appears() -> None:
    trace = parse_trace(fixture("tracert-unreachable"), "192.0.2.45")
    assert not trace.reached
    assert trace.hops[-1] == Hop(2, (None, None, None))


def test_traceroute_uses_numeric_hops_and_sanitizes_report() -> None:
    async def command(*args: str) -> CommandResult:
        assert args == (
            "tracert.exe",
            "-d",
            "-4",
            "-h",
            "12",
            "-w",
            "400",
            "192.0.2.45",
        )
        return CommandResult(0, fixture("tracert-partial"))

    result = asyncio.run(
        TracerouteCheck(TARGET, command=command, platform="win32").run()
    )
    assert result.status == "warn"
    assert result.value["destination_reached"] is False
    assert result.value["hops"] == [
        {"hop": 1, "rtt_ms": [0.5, 0.5, 2.0]},
        {"hop": 2, "rtt_ms": [None, None, None]},
        {"hop": 3, "rtt_ms": [10.0, None, 15.0]},
        {"hop": 4, "rtt_ms": [None, 8.0, None]},
    ]
    assert "192.0.2." not in result.model_dump_json()
    assert "198.51.100." not in result.model_dump_json()
