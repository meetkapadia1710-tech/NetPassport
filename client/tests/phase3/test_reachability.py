import asyncio
import errno
import http.client
import json
import socket
import subprocess
from pathlib import Path

import pytest

from netpassport.m3 import AsnCheck, IPReachabilityCheck
from netpassport.models import CheckEntry
from netpassport.transport import ProbeTarget
from netpassport.verdict import assess, load_rules

TARGET = ProbeTarget("127.0.0.1", 18000)
ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.integration
def test_ipv4_path_reaches_the_compose_probe() -> None:
    result = asyncio.run(IPReachabilityCheck(TARGET, 4).run())
    assert result.status == "ok"
    assert result.value["reachable"] is True
    assert "127.0.0.1" not in result.model_dump_json()


@pytest.mark.integration
@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
def test_ipv6_skips_for_ipv4_only_compose_probe(host: str) -> None:
    result = asyncio.run(IPReachabilityCheck(ProbeTarget(host, 18000), 6).run())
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


@pytest.mark.unit
def test_ipv6_skips_on_windows_network_unreachable_winerror(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def no_ipv6_network(
        host: str,
        port: int,
        *,
        family: socket.AddressFamily,
        happy_eyeballs_delay: float,
    ) -> None:
        error = OSError(errno.EINVAL, "The network location cannot be reached")
        setattr(error, "winerror", 1231)
        raise error

    monkeypatch.setattr(socket, "has_ipv6", True)
    monkeypatch.setattr(asyncio, "open_connection", no_ipv6_network)
    result = asyncio.run(IPReachabilityCheck(ProbeTarget("2001:db8::1", 8000), 6).run())
    assert result.status == "skip"
    assert result.error == "IPv6 is unavailable."


@pytest.mark.unit
def test_ipv6_skips_when_probe_has_no_ipv6_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def no_aaaa(
        host: str,
        port: int,
        *,
        family: socket.AddressFamily,
        happy_eyeballs_delay: float,
    ) -> None:
        raise socket.gaierror(socket.EAI_NONAME, "no AAAA record")

    monkeypatch.setattr(socket, "has_ipv6", True)
    monkeypatch.setattr(asyncio, "open_connection", no_aaaa)
    result = asyncio.run(
        IPReachabilityCheck(ProbeTarget("probe.example.net", 8000), 6).run()
    )
    assert result.status == "skip"
    assert result.error == "Probe has no IPv6 address."


@pytest.mark.unit
@pytest.mark.parametrize(
    "error",
    [TimeoutError(), ConnectionRefusedError(errno.ECONNREFUSED, "refused")],
)
def test_ipv6_fails_when_ipv6_present_but_blocked(
    monkeypatch: pytest.MonkeyPatch, error: OSError
) -> None:
    async def blocked(
        host: str,
        port: int,
        *,
        family: socket.AddressFamily,
        happy_eyeballs_delay: float,
    ) -> None:
        raise error

    monkeypatch.setattr(socket, "has_ipv6", True)
    monkeypatch.setattr(asyncio, "open_connection", blocked)
    result = asyncio.run(IPReachabilityCheck(ProbeTarget("2001:db8::1", 8000), 6).run())
    assert result.status == "fail"
    assert result.error == "Could not reach the probe over IPv6."


@pytest.mark.unit
def test_ipv6_skip_does_not_affect_score_or_verdicts() -> None:
    base = [
        CheckEntry(name="tcp_22", module="M4", status="ok"),
        CheckEntry(name="tcp_587", module="M4", status="ok"),
        CheckEntry(name="tcp_993", module="M4", status="ok"),
        CheckEntry(name="tcp_443", module="M4", status="ok"),
        CheckEntry(name="udp_3478", module="M4", status="ok"),
        CheckEntry(name="stun", module="M5", status="ok"),
        CheckEntry(name="udp_quality", module="M1", status="ok"),
        CheckEntry(name="dns", module="M5", status="ok"),
        CheckEntry(name="tls_interception", module="M5", status="ok"),
        CheckEntry(
            name="path_mtu",
            module="M3",
            status="ok",
            value={"likely_mtu_bytes": 1500},
        ),
    ]
    rules = load_rules()
    with_ok = assess(
        [*base, CheckEntry(name="ipv6_reachability", module="M3", status="ok")], rules
    )
    with_skip = assess(
        [
            *base,
            CheckEntry(
                name="ipv6_reachability",
                module="M3",
                status="skip",
                error="IPv6 is unavailable.",
            ),
        ],
        rules,
    )
    assert with_ok == with_skip
    assert with_skip.score == 100
