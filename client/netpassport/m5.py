import asyncio
import ipaddress
import secrets
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from pydantic import JsonValue

from netpassport.app_wire import (
    DnsAnswer,
    RecordType,
    dns_answer,
    dns_question,
    normalize_zone,
    quic_initial,
    stun_family,
    stun_request,
    valid_quic_negotiation,
)
from netpassport.m4 import Datagram, DatagramCheck, ValidateReply
from netpassport.models import CheckResult
from netpassport.network_paths import NO_ADDRESS
from netpassport.runner import Check
from netpassport.transport import ProbeSettings, exchange_udp, tls_fingerprint

TLS_TIMEOUT = 2.5
DNS_TIMEOUT = 3.0
Fingerprint = Callable[[str, int], Awaitable[str]]
SystemDns = Callable[[str, RecordType], Awaitable[frozenset[str]]]


class QuicCheck(DatagramCheck):
    name = "quic"
    module = "M5"

    def packet(self) -> tuple[bytes, ValidateReply]:
        destination, source = secrets.token_bytes(8), secrets.token_bytes(8)

        def validate(reply: bytes) -> dict[str, JsonValue] | None:
            if valid_quic_negotiation(reply, destination, source):
                return {"version_negotiation": True}
            return None

        return quic_initial(destination, source), validate


class StunCheck(DatagramCheck):
    name = "stun"
    module = "M5"

    def packet(self) -> tuple[bytes, ValidateReply]:
        transaction = secrets.token_bytes(12)

        def validate(reply: bytes) -> dict[str, JsonValue] | None:
            family = stun_family(reply, transaction)
            return {"family": family} if family is not None else None

        return stun_request(transaction), validate


class TlsCheck(Check):
    name = "tls_interception"
    module = "M5"
    timeout = 5.0

    def __init__(
        self,
        host: str,
        port: int | None,
        expected_fingerprint: str | None = None,
        fingerprint: Fingerprint = tls_fingerprint,
    ) -> None:
        self.host = host
        self.port = port
        self.expected_fingerprint = (
            expected_fingerprint.lower() if expected_fingerprint is not None else None
        )
        self.fingerprint = fingerprint

    async def run(self) -> CheckResult:
        if self.expected_fingerprint is None:
            return CheckResult(
                status="skip",
                error=(
                    "skip: cannot verify — could not reach NetPassport's API "
                    "to verify the certificate."
                ),
            )
        if self.port is None:
            return CheckResult(
                status="skip", error="TLS port is not advertised by the probe."
            )
        try:
            async with asyncio.timeout(TLS_TIMEOUT):
                actual = await self.fingerprint(self.host, self.port)
        except TimeoutError:
            return CheckResult(status="fail", value={"reason": "timeout"})
        except (OSError, ValueError):
            return CheckResult(status="fail", value={"reason": "tls_error"})
        if actual != self.expected_fingerprint:
            return CheckResult(status="fail", value={"reason": "fingerprint_mismatch"})
        return CheckResult(status="ok", value={"fingerprint_matches": True})


@dataclass(frozen=True)
class DnsRecord:
    name: str
    kind: RecordType
    address: str


def dns_records(settings: ProbeSettings) -> tuple[str, list[DnsRecord]]:
    zone = normalize_zone(settings.dns_zone or "")
    records: list[DnsRecord] = []
    expected: tuple[tuple[str, RecordType], ...] = (
        ("probe", "A"),
        ("probe", "AAAA"),
        ("echo", "A"),
    )
    for label, kind in expected:
        name = f"{label}.{zone}"
        value = settings.dns_records.get(name, {}).get(kind)
        if value is None:
            raise ValueError("Incomplete probe DNS record set")
        address = ipaddress.ip_address(value)
        if address.version != (4 if kind == "A" else 6):
            raise ValueError("Probe DNS address does not match the record type")
        records.append(DnsRecord(name, kind, str(address)))
    return zone, records


def missing_name(zone: str) -> str:
    return f"missing-{secrets.token_hex(6)}.{zone}"


async def system_lookup(name: str, kind: RecordType) -> frozenset[str]:
    loop = asyncio.get_running_loop()
    family = socket.AF_INET if kind == "A" else socket.AF_INET6
    try:
        results = await loop.getaddrinfo(
            name + ".", None, family=family, type=socket.SOCK_STREAM
        )
    except socket.gaierror as error:
        if error.errno in NO_ADDRESS:
            return frozenset()
        raise
    return frozenset(str(ipaddress.ip_address(sockaddr[0])) for *_, sockaddr in results)


async def query_probe(
    host: str, port: int, name: str, kind: RecordType, exchange: Datagram = exchange_udp
) -> DnsAnswer:
    question = dns_question(name, kind, secrets.randbelow(65536))
    reply = await exchange(host, port, question)
    return dns_answer(reply, question, kind)


class ProbeDnsCheck(Check):
    name = "dns"
    module = "M5"
    timeout = 5.0

    def __init__(
        self,
        host: str,
        settings: ProbeSettings | None,
        exchange: Datagram = exchange_udp,
    ) -> None:
        self.host = host
        self.settings = settings
        self.exchange = exchange

    async def run(self) -> CheckResult:
        if self.settings is None or self.settings.dns_port is None:
            return CheckResult(
                status="skip", error="DNS port is not advertised by the probe."
            )
        port = self.settings.dns_port
        try:
            zone, records = dns_records(self.settings)
            async with asyncio.timeout(DNS_TIMEOUT):
                for record in records:
                    answer = await query_probe(
                        self.host, port, record.name, record.kind, self.exchange
                    )
                    if answer.rcode != 0 or answer.addresses != {record.address}:
                        return CheckResult(
                            status="fail", value={"reason": "unexpected_dns_answer"}
                        )
                missing = await query_probe(
                    self.host, port, missing_name(zone), "A", self.exchange
                )
        except TimeoutError:
            return CheckResult(status="fail", value={"reason": "timeout"})
        except (OSError, ValueError):
            return CheckResult(status="fail", value={"reason": "dns_error"})
        if missing.addresses:
            return CheckResult(status="fail", value={"reason": "wildcarded_nxdomain"})
        if missing.rcode != 3:
            return CheckResult(status="fail", value={"reason": "expected_nxdomain"})
        return CheckResult(
            status="ok", value={"records_checked": len(records), "nxdomain": True}
        )


class SystemDnsCheck(Check):
    name = "dns_system"
    module = "M5"
    timeout = 5.0

    def __init__(
        self,
        zone: str | None,
        settings: ProbeSettings | None,
        lookup: SystemDns = system_lookup,
    ) -> None:
        self.zone = zone
        self.settings = settings
        self.lookup = lookup

    async def run(self) -> CheckResult:
        if self.zone is None:
            return CheckResult(
                status="skip",
                error=(
                    "Resolver filtering was not checked because no DNS test zone "
                    "is configured."
                ),
            )
        if self.settings is None or self.zone != self.settings.dns_zone:
            return CheckResult(
                status="skip",
                error=(
                    "Resolver filtering was not checked because the probe DNS "
                    "test zone does not match."
                ),
            )
        try:
            zone, records = dns_records(self.settings)
            async with asyncio.timeout(DNS_TIMEOUT):
                for record in records:
                    addresses = await self.lookup(record.name, record.kind)
                    if addresses != {record.address}:
                        return CheckResult(
                            status="fail", value={"reason": "filtered_or_modified"}
                        )
                missing = await self.lookup(missing_name(zone), "A")
        except TimeoutError:
            return CheckResult(status="fail", value={"reason": "timeout"})
        except (OSError, ValueError):
            return CheckResult(status="fail", value={"reason": "dns_error"})
        if missing:
            return CheckResult(status="fail", value={"reason": "wildcarded_nxdomain"})
        return CheckResult(
            status="ok", value={"records_checked": len(records), "nxdomain": True}
        )
