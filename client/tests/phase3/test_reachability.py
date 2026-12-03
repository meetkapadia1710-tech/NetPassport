import asyncio
import errno
import http.client
import json
import socket
import subprocess
from pathlib import Path

import pytest

from netpassport.m3 import AsnCheck, IPReachabilityCheck
from netpassport.transport import ProbeTarget

TARGET = ProbeTarget("127.0.0.1", 18000)
ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.integration
def test_ipv4_path_reaches_the_compose_probe() -> None:
    result = asyncio.run(IPReachabilityCheck(TARGET, 4).run())
    assert result.status == "ok"
    assert result.value["reachable"] is True
    assert "127.0.0.1" not in result.model_dump_json()


@pytest.mark.integration
def test_ipv6_skips_for_ipv4_only_compose_probe() -> None:
    result = asyncio.run(IPReachabilityCheck(TARGET, 6).run())
    assert result.status == "skip"
    assert result.error in {
        "Probe has no IPv6 address.",
        "IPv6 is unavailable on this device.",
        "IPv6 is unavailable.",
    }


@pytest.mark.integration
def test_asn_skips_for_local_compose_peer() -> None:
    result = asyncio.run(AsnCheck(TARGET).run())
    assert result.status == "skip"
    assert result.value == {"asn": "unknown"}
    assert result.error == "ASN unavailable."


@pytest.mark.integration
def test_probe_does_not_trust_or_log_forwarded_ip() -> None:
    full_ip = "93.184.216.87"
    connection = http.client.HTTPConnection(TARGET.host, TARGET.port, timeout=4)
    try:
        connection.request("GET", "/v1/probe/asn", headers={"X-Forwarded-For": full_ip})
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read()) == {
            "asn": "unknown",
            "asn_name": None,
            "country": None,
        }
    finally:
        connection.close()

    logs = subprocess.run(
        ["docker", "compose", "logs", "--no-color", "probe"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    assert full_ip not in logs.stdout + logs.stderr


@pytest.mark.unit
def test_ipv6_skips_when_os_has_no_ipv6_socket_support(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "has_ipv6", False)
    result = asyncio.run(IPReachabilityCheck(TARGET, 6).run())
    assert result.status == "skip"
    assert result.error == "IPv6 is unavailable on this device."


@pytest.mark.unit
def test_ipv6_skips_when_os_has_no_ipv6_route(monkeypatch: pytest.MonkeyPatch) -> None:
    async def no_route(
        host: str,
        port: int,
        *,
        family: socket.AddressFamily,
        happy_eyeballs_delay: float,
    ) -> None:
        assert (host, port, family) == ("2001:db8::1", 18000, socket.AF_INET6)
        raise OSError(errno.ENETUNREACH, "network is unreachable")

    monkeypatch.setattr(socket, "has_ipv6", True)
    monkeypatch.setattr(asyncio, "open_connection", no_route)
    target = ProbeTarget("2001:db8::1", 18000, "2001:db8::1")
    result = asyncio.run(IPReachabilityCheck(target, 6).run())
    assert result.status == "skip"
    assert result.error == "IPv6 is unavailable."
