import asyncio
import subprocess
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from netpassport.app_wire import RecordType
from netpassport.m5 import query_probe
from netpassport.models import CheckEntry
from netpassport.runner import run_scan
from netpassport.scan import transport_application_checks
from netpassport.transport import ProbeTarget, discover

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[3]
HOST = "127.0.0.1"
ZONE = "netpassport.test"


@pytest.fixture(scope="module")
def chaos_port() -> Iterator[int]:
    def compose(*args: str, timeout: int) -> None:
        result = subprocess.run(
            ["docker", "compose", "--profile", "test", *args],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        assert result.returncode == 0, result.stdout + result.stderr

    try:
        compose("up", "-d", "--wait", "--wait-timeout", "30", "probe-chaos", timeout=45)
        yield 28000
    finally:
        compose("rm", "--stop", "--force", "probe-chaos", timeout=15)


async def run_checks(port: int, only: set[str] | None = None) -> dict[str, CheckEntry]:
    target = ProbeTarget(HOST, port)
    discovery = await discover(target)
    assert discovery is not None
    settings, address = discovery

    async def controlled_resolver(name: str, kind: RecordType) -> frozenset[str]:
        answer = await query_probe(HOST, 10053, name, kind)
        assert answer.rcode in {0, 3}
        return answer.addresses

    checks = transport_application_checks(
        replace(target, address=address), settings, ZONE, controlled_resolver
    )
    selected = (
        checks if only is None else [check for check in checks if check.name in only]
    )
    report = await run_scan(selected)
    return {check.name: check for check in report.checks}


def test_clean_probe_every_m4_and_m5_check_passes() -> None:
    entries = asyncio.run(run_checks(18000))
    assert len(entries) == 16
    failures = {
        name: entry.model_dump()
        for name, entry in entries.items()
        if entry.status != "ok"
    }
    assert failures == {}
    assert entries["quic"].value == {"version_negotiation": True}
    assert entries["stun"].value == {"family": "IPv4"}
    assert entries["dns"].value == {"records_checked": 3, "nxdomain": True}
    assert entries["dns_system"].value == {"records_checked": 3, "nxdomain": True}
    assert HOST not in entries["stun"].model_dump_json()


def test_port_22_refuse(chaos_port: int) -> None:
    result = asyncio.run(run_checks(chaos_port, {"tcp_22"}))["tcp_22"]
    assert result.status == "fail"
    assert result.value == {"reason": "refused"}


def test_port_25_blackhole(chaos_port: int) -> None:
    result = asyncio.run(run_checks(chaos_port, {"tcp_25"}))["tcp_25"]
    assert result.status == "fail"
    assert result.value == {"reason": "timeout"}


def test_udp_443_drops_quic_and_leaves_tcp_443_working(chaos_port: int) -> None:
    entries = asyncio.run(run_checks(chaos_port, {"quic", "tcp_443"}))
    assert entries["quic"].status == "fail"
    assert entries["quic"].value == {"reason": "timeout"}
    assert entries["tcp_443"].status == "ok"


def test_wrong_cert_fails_tls(chaos_port: int) -> None:
    result = asyncio.run(run_checks(chaos_port, {"tls_interception"}))[
        "tls_interception"
    ]
    assert result.status == "fail"
    assert result.value == {"reason": "fingerprint_mismatch"}


def test_dns_tamper_fails(chaos_port: int) -> None:
    result = asyncio.run(run_checks(chaos_port, {"dns"}))["dns"]
    assert result.status == "fail"
    assert result.value == {"reason": "unexpected_dns_answer"}
