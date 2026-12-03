import asyncio
from pathlib import Path

import pytest

from netpassport.checks import (
    CaptivePortalCheck,
    GatewayCheck,
    ThroughputCheck,
    UdpQualityCheck,
    WifiCheck,
)
from netpassport.models import Status
from netpassport.transport import HTTP_PATH, HttpResponse, ProbeTarget
from netpassport.windows import CommandResult, WifiDetails, parse_wifi

pytestmark = pytest.mark.unit
FIXTURES = Path(__file__).with_name("fixtures")
TARGET = ProbeTarget("localhost", 18000)


def fixture(name: str) -> str:
    return (FIXTURES / f"{name}.txt").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("samples", "expected_status", "metrics"),
    [
        ([10.0, 12.0] * 25, "ok", (11, 2, 0, "ok", "ok")),
        ([300.0] * 50, "warn", (300, 0, 0, "warn", "ok")),
        ([10.0] * 35 + [None] * 15, "fail", (10, 0, 30, "ok", "fail")),
        ([None] * 50, "fail", (None, None, 100, "skip", "fail")),
    ],
)
def test_udp_quality(
    samples: list[float | None],
    expected_status: Status,
    metrics: tuple[float | str | None, ...],
) -> None:
    async def measure(host: str, port: int, count: int) -> list[float | None]:
        assert (host, port, count) == ("localhost", 15000, 50)
        return samples

    result = asyncio.run(UdpQualityCheck("localhost", 15000, measure).run())
    assert result.status == expected_status
    assert (
        tuple(
            result.value[key]
            for key in (
                "latency_ms",
                "jitter_ms",
                "loss_pct",
                "latency_status",
                "loss_status",
            )
        )
        == metrics
    )
    assert result.value["packets_sent"] == 50


def test_udp_quality_skips_without_probe_port() -> None:
    result = asyncio.run(UdpQualityCheck("localhost", None).run())
    assert result.status == "skip"


@pytest.mark.parametrize(
    ("status", "reported_size", "expected"),
    [
        (200, 131072, "ok"),
        (200, 10, "fail"),
        (500, 131072, "fail"),
    ],
)
def test_upload_throughput(status: int, reported_size: int, expected: Status) -> None:
    async def post(
        target: ProbeTarget, path: HTTP_PATH, body: bytes | None
    ) -> HttpResponse:
        assert target == TARGET
        assert path == "/v1/probe/echo"
        assert body is not None and len(body) == 131072
        return HttpResponse(status, {}, f'{{"size": {reported_size}}}'.encode())

    result = asyncio.run(ThroughputCheck(TARGET, post).run())
    assert result.status == expected
    if expected == "ok":
        assert result.value["bytes"] == 131072
        rate = result.value["upload_mbps"]
        assert isinstance(rate, float) and rate > 0


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (HttpResponse(204, {"x-netpassport-probe": "captive-v1"}, b""), "ok"),
        (HttpResponse(204, {"x-netpassport-probe": "captive-v1"}, b"x"), "fail"),
        (HttpResponse(204, {"x-netpassport-probe": "different"}, b""), "fail"),
        (HttpResponse(302, {"location": "http://login.example.test"}, b""), "fail"),
        (HttpResponse(200, {}, b"<html>Sign in</html>"), "fail"),
        (HttpResponse(503, {}, b""), "warn"),
    ],
)
def test_captive_portal(response: HttpResponse, expected: Status) -> None:
    async def get(
        target: ProbeTarget, path: HTTP_PATH, body: bytes | None
    ) -> HttpResponse:
        assert (target, path, body) == (TARGET, "/v1/probe/captive", None)
        return response

    result = asyncio.run(CaptivePortalCheck(TARGET, get).run())
    assert result.status == expected
    assert result.value == {"http_status": response.status}
    assert "login" not in result.model_dump_json()


def test_captive_portal_connection_error() -> None:
    async def get(
        target: ProbeTarget, path: HTTP_PATH, body: bytes | None
    ) -> HttpResponse:
        raise ConnectionRefusedError("private endpoint")

    result = asyncio.run(CaptivePortalCheck(TARGET, get).run())
    assert result.status == "warn"
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    ("ping", "expected"), [("ping-ok", "ok"), ("ping-unreachable", "fail")]
)
def test_gateway_uses_lowest_metric_active_route(ping: str, expected: Status) -> None:
    commands: list[tuple[str, ...]] = []

    async def command(*args: str) -> CommandResult:
        commands.append(args)
        return CommandResult(0, fixture("route" if args[0] == "route.exe" else ping))

    result = asyncio.run(GatewayCheck(command, "win32").run())
    assert result.status == expected
    assert commands == [
        ("route.exe", "print", "-4"),
        ("ping.exe", "-4", "-n", "1", "-w", "1200", "198.51.100.1"),
    ]
    assert result.value == {"reachable": expected == "ok"}
    assert "198.51.100.1" not in result.model_dump_json()


def test_gateway_skips_if_there_is_no_ipv4_route() -> None:
    async def command(*args: str) -> CommandResult:
        assert args == ("route.exe", "print", "-4")
        return CommandResult(0, "No active routes.")

    assert asyncio.run(GatewayCheck(command, "win32").run()).status == "skip"


@pytest.mark.parametrize(
    ("name", "details"),
    [
        ("wifi-24", WifiDetails(2.4, 11, 67)),
        ("wifi-5", WifiDetails(5.0, 149, 84)),
        ("wifi-disconnected", None),
        ("ethernet", None),
    ],
)
def test_wifi_fixtures(name: str, details: WifiDetails | None) -> None:
    output = fixture(name)
    assert parse_wifi(output) == details

    async def command(*args: str) -> CommandResult:
        assert args == ("netsh.exe", "wlan", "show", "interfaces")
        return CommandResult(0, output)

    result = asyncio.run(WifiCheck(command, "win32").run())
    if details is None:
        assert result.status == "skip"
        assert result.value == {}
    else:
        assert result.status == "ok"
        assert result.value == {
            "band_ghz": details.band_ghz,
            "channel": details.channel,
            "signal_pct": details.signal_pct,
        }
    assert "Example" not in result.model_dump_json()
    assert "02:" not in result.model_dump_json()


def test_wifi_skips_when_windows_denies_location_access() -> None:
    async def command(*args: str) -> CommandResult:
        return CommandResult(1, "Network shell commands need location permission.")

    result = asyncio.run(WifiCheck(command, "win32").run())
    assert result.status == "skip"
    assert result.error == "Windows location permission is unavailable."
