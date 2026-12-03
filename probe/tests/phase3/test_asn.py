import asyncio
import ipaddress
import struct
from collections.abc import Callable
from functools import partial
from pathlib import Path

import pytest

from probe.asn import (
    CACHE_TTL,
    AsnInfo,
    AsnLookup,
    client_prefix,
    origin_name,
    parse_origin_txt,
)
from probe.cymru_dns import query_txt
from probe.dns import parse_question

FIXTURES = Path(__file__).with_name("fixtures")


@pytest.mark.unit
@pytest.mark.parametrize(
    ("name", "expected"),
    [("origin", (64496,)), ("multiple", (65551, 65552)), ("unknown", ())],
)
def test_team_cymru_txt_fixture(name: str, expected: tuple[int, ...]) -> None:
    text = (FIXTURES / f"cymru-{name}.txt").read_text(encoding="utf-8")
    assert parse_origin_txt(text) == expected


@pytest.mark.unit
@pytest.mark.parametrize(
    "record",
    [
        "",
        "64496",
        "0 | prefix | ZZ | arin | date",
        "4294967296 | prefix | ZZ | arin | date",
    ],
)
def test_team_cymru_txt_parser_rejects_invalid_records(record: str) -> None:
    assert parse_origin_txt(record) == ()


@pytest.mark.unit
@pytest.mark.parametrize(
    ("ip", "network", "query"),
    [
        ("93.184.216.87", "93.184.216.0/24", "0.216.184.93.origin.asn.cymru.com"),
        (
            "::ffff:93.184.216.87",
            "93.184.216.0/24",
            "0.216.184.93.origin.asn.cymru.com",
        ),
        (
            "2001:4860:abcd:1234::beef",
            "2001:4860:abcd::/48",
            "d.c.b.a.0.6.8.4.1.0.0.2.origin6.asn.cymru.com",
        ),
    ],
)
def test_prefix_truncation(ip: str, network: str, query: str) -> None:
    prefix = client_prefix(ip)
    assert prefix == ipaddress.ip_network(network)
    assert prefix is not None and origin_name(prefix) == query


class FakeResolver(asyncio.DatagramProtocol):
    def __init__(self, reply: Callable[[str], bytes]) -> None:
        self.reply = reply
        self.queries: list[str] = []
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.DatagramTransport)
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        question = parse_question(data)
        assert question is not None and question.type == 16
        self.queries.append(question.name)
        text = self.reply(question.name)
        payload = bytes([len(text)]) + text
        answer = struct.pack("!6H", question.id, 0x8180, 1, 1, 0, 0)
        answer += question.wire + struct.pack("!HHHIH", 0xC00C, 16, 1, 60, len(payload))
        assert self.transport is not None
        self.transport.sendto(answer + payload, addr)


@pytest.mark.unit
def test_cymru_lookup_wire_queries_cache_and_logs(
    caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    full_ip = "93.184.216.87"
    origin = "0.216.184.93.origin.asn.cymru.com"
    details = "as64496.asn.cymru.com"

    def provider(name: str) -> bytes:
        return {
            origin: b"64496 | 93.184.216.0/24 | US | arin | 1998-09-25",
            details: b"64496 | US | arin | 1998-09-25 | Example Network",
        }[name]

    async def exercise() -> None:
        protocol = FakeResolver(provider)
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: protocol, local_addr=("127.0.0.1", 0)
        )
        clock = 0.0
        try:
            port = transport.get_extra_info("sockname")[1]
            resolver = partial(query_txt, resolver="127.0.0.1", port=port)
            lookup = AsnLookup(resolver, clock=lambda: clock)
            result = await lookup.lookup(client_prefix(full_ip))
            assert result == AsnInfo(64496, "Example Network", "US")
            assert await lookup.lookup(client_prefix("93.184.216.99")) == result
            assert protocol.queries == [origin, details]
            assert await lookup.lookup(ipaddress.ip_network(full_ip)) is None
            assert await lookup.lookup(client_prefix("127.0.0.1")) is None
            assert protocol.queries == [origin, details]

            clock = CACHE_TTL
            assert await lookup.lookup(client_prefix(full_ip)) == result
            assert protocol.queries == [origin, details, origin, details]
            assert all("87.216.184.93" not in query for query in protocol.queries)
        finally:
            transport.close()

    asyncio.run(exercise())
    captured = capsys.readouterr()
    assert full_ip not in caplog.text + captured.out + captured.err


@pytest.mark.unit
def test_resolver_exception_does_not_log_full_ip(
    caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    full_ip = "93.184.216.87"

    async def error(name: str) -> list[str]:
        raise TimeoutError(full_ip)

    assert asyncio.run(AsnLookup(error).lookup(client_prefix(full_ip))) is None
    captured = capsys.readouterr()
    assert full_ip not in caplog.text + captured.out + captured.err
