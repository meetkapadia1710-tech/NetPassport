import asyncio

import pytest

from netpassport.app_wire import RecordType
from netpassport.m4 import TcpCheck, UdpEchoCheck
from netpassport.m5 import (
    ProbeDnsCheck,
    QuicCheck,
    StunCheck,
    SystemDnsCheck,
    TlsCheck,
)
from netpassport.runner import Check
from netpassport.transport import ProbeSettings
from probe import dns
from probe.service import CERT, WRONG_CERT, fingerprint

pytestmark = pytest.mark.unit
HOST = "127.0.0.1"
ZONE = "netpassport.test"
RECORDS = {
    f"probe.{ZONE}": {"A": "192.0.2.42", "AAAA": "2001:db8::42"},
    f"echo.{ZONE}": {"A": "198.51.100.42"},
}
SETTINGS = ProbeSettings(
    udp_ports=[10053], dns_port=10053, dns_zone=ZONE, dns_records=RECORDS
)


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (ConnectionResetError(), "refused"),
        (ConnectionRefusedError(), "refused"),
        (asyncio.IncompleteReadError(b"", 15), "refused"),
        (asyncio.IncompleteReadError(b"x", 15), "unexpected_echo"),
        (OSError(), "unreachable"),
        (TimeoutError(), "timeout"),
    ],
)
def test_tcp_errors_preserve_reason(error: Exception, reason: str) -> None:
    async def probe(host: str, port: int, payload: bytes) -> tuple[float, bytes]:
        assert (host, port) == (HOST, 10022)
        assert payload.startswith(b"NP-TCP-")
        raise error

    result = asyncio.run(TcpCheck(HOST, 22, 10022, probe).run())
    assert result.status == "fail"
    assert result.value == {"reason": reason}


def test_tcp_reports_handshake_timing_and_retransmit_hint() -> None:
    async def probe(host: str, port: int, payload: bytes) -> tuple[float, bytes]:
        return 301.314, payload

    result = asyncio.run(TcpCheck(HOST, 22, 10022, probe).run())
    assert result.status == "ok"
    assert result.value == {"handshake_ms": 301.31, "possible_retransmit": True}


async def datagram_timeout(host: str, port: int, packet: bytes) -> bytes:
    raise TimeoutError


@pytest.mark.parametrize(
    "check",
    [
        UdpEchoCheck(HOST, 443, 10443, datagram_timeout),
        QuicCheck(HOST, 10443, datagram_timeout),
        StunCheck(HOST, 13478, datagram_timeout),
        ProbeDnsCheck(HOST, SETTINGS, datagram_timeout),
    ],
)
def test_datagram_timeout_reason(check: Check) -> None:
    result = asyncio.run(check.run())
    assert result.status == "fail"
    assert result.value == {"reason": "timeout"}


def test_tls_check_verifies_expected_fingerprint_and_skips_when_missing() -> None:
    expected = fingerprint(CERT)

    async def matching(host: str, port: int) -> str:
        return expected

    async def mismatched(host: str, port: int) -> str:
        return fingerprint(WRONG_CERT)

    ok_result = asyncio.run(TlsCheck(HOST, 18443, expected, matching).run())
    assert ok_result.status == "ok"
    assert ok_result.value == {"fingerprint_matches": True}

    fail_result = asyncio.run(TlsCheck(HOST, 18443, expected, mismatched).run())
    assert fail_result.status == "fail"
    assert fail_result.value == {"reason": "fingerprint_mismatch"}

    skip_result = asyncio.run(TlsCheck(HOST, 18443, None, matching).run())
    assert skip_result.status == "skip"
    assert "cannot verify" in (skip_result.error or "")


@pytest.mark.parametrize(
    ("exception", "reason"), [(TimeoutError(), "timeout"), (OSError(), "tls_error")]
)
def test_tls_timeout_and_connection_errors(exception: OSError, reason: str) -> None:
    async def peer(host: str, port: int) -> str:
        raise exception

    result = asyncio.run(TlsCheck(HOST, 18443, fingerprint(CERT), peer).run())
    assert result.status == "fail"
    assert result.value == {"reason": reason}


@pytest.mark.parametrize(
    ("behavior", "status", "reason"),
    [
        ("clean", "ok", None),
        ("filtered", "fail", "filtered_or_modified"),
        ("wildcard", "fail", "wildcarded_nxdomain"),
        ("timeout", "fail", "timeout"),
    ],
)
def test_system_dns_behavior(behavior: str, status: str, reason: str | None) -> None:
    async def resolve(name: str, kind: RecordType) -> frozenset[str]:
        assert name.endswith(f".{ZONE}")
        if behavior == "timeout":
            raise TimeoutError
        if name.startswith("missing-"):
            return (
                frozenset({"203.0.113.99"}) if behavior == "wildcard" else frozenset()
            )
        if behavior == "filtered" and name.startswith("echo."):
            return frozenset()
        return frozenset({RECORDS[name][kind]})

    result = asyncio.run(SystemDnsCheck(ZONE, SETTINGS, resolve).run())
    assert result.status == status
    if reason is None:
        assert result.value == {"records_checked": 3, "nxdomain": True}
    else:
        assert result.value == {"reason": reason}


def test_system_dns_never_queries_a_zone_from_untrusted_metadata() -> None:
    async def resolve(name: str, kind: RecordType) -> frozenset[str]:
        pytest.fail(
            "Name resolution was attempted for a zone the operator did not select"
        )

    result = asyncio.run(SystemDnsCheck("different.test", SETTINGS, resolve).run())
    assert result.status == "skip"
    assert "does not match" in (result.error or "")

    unconfigured = asyncio.run(SystemDnsCheck(None, SETTINGS, resolve).run())
    assert unconfigured.status == "skip"
    assert (
        unconfigured.error
        == "Resolver filtering was not checked because no DNS test zone is configured."
    )


@pytest.mark.parametrize(
    ("behavior", "reason"),
    [("wildcard", "wildcarded_nxdomain"), ("nodata", "expected_nxdomain")],
)
def test_probe_dns_checks_nxdomain(behavior: str, reason: str) -> None:
    async def exchange(host: str, port: int, packet: bytes) -> bytes:
        assert (host, port) == (HOST, 10053)
        question = dns.parse_question(packet)
        assert question is not None
        if question.name.startswith("missing-"):
            if behavior == "wildcard":
                return dns.answer(
                    question, records={question.name: {dns.A: "203.0.113.99"}}
                )
            # An existing name with no A record produces NOERROR with an empty answer.
            return dns.answer(
                question, records={question.name: {dns.AAAA: "2001:db8::42"}}
            )
        assert question.name in RECORDS
        return dns.answer(question)

    result = asyncio.run(ProbeDnsCheck(HOST, SETTINGS, exchange).run())
    assert result.status == "fail"
    assert result.value == {"reason": reason}
