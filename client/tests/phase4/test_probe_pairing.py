import asyncio
from collections.abc import Sequence

import pytest

from netpassport import scan
from netpassport.m4 import TcpCheck
from netpassport.models import ScanReport
from netpassport.runner import Check
from netpassport.scan import ProbeMismatch, scan_probe
from netpassport.transport import ProbeSettings, ProbeTarget

pytestmark = pytest.mark.unit


def settings(offset: int) -> ProbeSettings:
    return ProbeSettings(
        port_offset=offset,
        tcp_ports=[port + offset for port in (22, 443)],
        udp_ports=[5000 + offset],
        http_port=8000 + offset,
        tls_port=8443 + offset,
        tls_fingerprint_sha256="a" * 64,
    )


def planned_checks(
    monkeypatch: pytest.MonkeyPatch, target: ProbeTarget, api: ProbeSettings | None
) -> list[Check]:
    planned: list[Check] = []

    async def fetch(api_url: str) -> ProbeSettings | None:
        return api

    async def discover(target: ProbeTarget) -> tuple[ProbeSettings, str]:
        return settings(20_000), "127.0.0.1"

    async def run(checks: Sequence[Check], **options: object) -> ScanReport:
        planned.extend(checks)
        return ScanReport(duration_ms=0, checks=[])

    monkeypatch.setattr(scan, "fetch_api_probe_config", fetch)
    monkeypatch.setattr(scan, "discover", discover)
    monkeypatch.setattr(scan, "run_scan", run)
    asyncio.run(scan_probe(target))
    return planned


def tcp_ports(checks: list[Check]) -> dict[str, int | None]:
    return {
        check.name: check.port
        for check in checks
        if isinstance(check, TcpCheck) and check.name in {"tcp_22", "tcp_443"}
    }


def test_remote_scan_refuses_settings_for_another_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    remote = ProbeTarget("probe.example.net", 8000)
    with pytest.raises(ProbeMismatch, match="port 18000.*port 8000"):
        planned_checks(monkeypatch, remote, settings(10_000))


def test_remote_scan_uses_the_ports_of_its_own_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    remote = ProbeTarget("probe.example.net", 8000)
    checks = planned_checks(monkeypatch, remote, settings(0))
    assert tcp_ports(checks) == {"tcp_22": 22, "tcp_443": 443}


def test_remote_scan_still_runs_when_the_network_blocks_the_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    remote = ProbeTarget("probe.example.net", 8000)
    checks = planned_checks(monkeypatch, remote, None)
    assert tcp_ports(checks) == {"tcp_22": None, "tcp_443": None}


def test_local_scan_prefers_the_ports_of_the_probe_it_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    local = ProbeTarget("127.0.0.1", 28_000)
    checks = planned_checks(monkeypatch, local, settings(10_000))
    assert tcp_ports(checks) == {"tcp_22": 20_022, "tcp_443": 20_443}


def test_only_udp_quality_is_measured_apart_from_other_traffic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    remote = ProbeTarget("probe.example.net", 8000)
    checks = planned_checks(monkeypatch, remote, settings(0))
    assert [check.name for check in checks if check.exclusive] == ["udp_quality"]
