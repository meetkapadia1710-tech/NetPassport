import asyncio
import json
import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from netpassport.models import CheckEntry
from netpassport.scan import scan_probe
from netpassport.transport import ProbeTarget

ROOT = Path(__file__).resolve().parents[3]
pytestmark = pytest.mark.integration


def compose(*args: str, chaos: str, timeout: int = 15) -> None:
    result = subprocess.run(
        ["docker", "compose", "--profile", "test", *args],
        cwd=ROOT,
        env={**os.environ, "PROBE_QUALITY_CHAOS": chaos},
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.fixture
def quality_probe(request: pytest.FixtureRequest) -> Iterator[ProbeTarget]:
    chaos = json.dumps({"udp:5000": request.param})
    try:
        compose(
            "up",
            "-d",
            "--wait",
            "--wait-timeout",
            "30",
            "probe-quality",
            chaos=chaos,
            timeout=45,
        )
        yield ProbeTarget("localhost", 38000)
    finally:
        compose("rm", "--stop", "--force", "probe-quality", chaos=chaos)


def scan(target: ProbeTarget) -> dict[str, CheckEntry]:
    report = asyncio.run(scan_probe(target))
    assert report.duration_ms < 60_000
    entries = {item.name: item for item in report.checks}
    assert entries.keys() == {
        "udp_quality",
        "upload_throughput",
        "gateway_reachability",
        "captive_portal",
        "wifi",
        "ipv4_reachability",
        "ipv6_reachability",
        "path_mtu",
        "traceroute",
        "asn",
        "tcp_22",
        "tcp_25",
        "tcp_465",
        "tcp_587",
        "tcp_80",
        "tcp_443",
        "tcp_993",
        "udp_53",
        "udp_443",
        "udp_3478",
        "udp_5000",
        "quic",
        "stun",
        "dns",
        "dns_system",
        "tls_interception",
    }
    return entries


def test_clean_probe_is_ok() -> None:
    entries = scan(ProbeTarget.from_host("localhost", None))
    assert entries["udp_quality"].status == "ok"
    assert entries["udp_quality"].value["packets_received"] == 50
    assert entries["udp_quality"].value["loss_pct"] == 0
    assert entries["upload_throughput"].status == "ok"
    assert entries["upload_throughput"].value["bytes"] == 131072
    assert entries["captive_portal"].status == "ok"
    assert entries["captive_portal"].value["http_status"] == 204


@pytest.mark.parametrize("quality_probe", [{"delay_ms": 300}], indirect=True)
def test_udp_delay_warns_about_latency(quality_probe: ProbeTarget) -> None:
    entries = scan(quality_probe)
    quality = entries["udp_quality"]
    assert quality.status == "warn"
    assert quality.value["latency_status"] == "warn"
    assert quality.value["loss_pct"] == 0
    latency = quality.value["latency_ms"]
    assert isinstance(latency, float) and 275 <= latency < 600
    assert entries["captive_portal"].status == "ok"


@pytest.mark.parametrize("quality_probe", [{"drop_pct": 30}], indirect=True)
def test_udp_drop_fails_loss_check(quality_probe: ProbeTarget) -> None:
    entries = scan(quality_probe)
    quality = entries["udp_quality"]
    assert quality.status == "fail"
    assert quality.value["loss_status"] == "fail"
    assert quality.value["latency_status"] == "ok"
    loss = quality.value["loss_pct"]
    assert isinstance(loss, float) and 10 <= loss < 65
    assert entries["upload_throughput"].status == "ok"
