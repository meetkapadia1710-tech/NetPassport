import ipaddress
import struct

import pytest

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
from probe.application_wire import quic_negotiation, stun_binding

pytestmark = pytest.mark.unit
DEST, SOURCE = b"dest1234", b"src56789"
TRANSACTION = bytes(range(12))


def test_quic_wire_echoes_connection_ids_in_reverse() -> None:
    initial = quic_initial(DEST, SOURCE)
    assert len(initial) == 1200
    assert initial[:6] == b"\xc0\x0a\x0a\x0a\x0a\x08"
    response = quic_negotiation(initial)
    assert response == b"\xc0\0\0\0\0\x08" + SOURCE + b"\x08" + DEST + b"\0\0\0\x01"
    assert valid_quic_negotiation(response, DEST, SOURCE)
    assert not valid_quic_negotiation(response, SOURCE, DEST)
    assert not valid_quic_negotiation(response[:-1], DEST, SOURCE)
    assert not valid_quic_negotiation(initial, DEST, SOURCE)
    assert quic_negotiation(initial[:1199]) is None


@pytest.mark.parametrize(
    ("host", "family"),
    [("192.0.2.2", "IPv4"), ("2001:db8::2", "IPv6"), ("::ffff:192.0.2.2", "IPv4")],
)
def test_stun_validates_binding_and_retains_only_family(host: str, family: str) -> None:
    request = stun_request(TRANSACTION)
    assert request[:8] == bytes.fromhex("000100002112a442")
    response = stun_binding(request, host, 56789)
    assert response is not None
    assert stun_family(response, TRANSACTION) == family
    assert response[20:22] == b"\x00\x20"
    assert int.from_bytes(response[26:28]) ^ 0x2112 == 56789
    decoded = bytes(a ^ b for a, b in zip(response[28:], request[4:], strict=False))
    normalized = ipaddress.ip_address(host)
    if isinstance(normalized, ipaddress.IPv6Address) and normalized.ipv4_mapped:
        normalized = normalized.ipv4_mapped
    assert decoded == normalized.packed
    assert stun_family(response, b"\xff" * 12) is None
    assert stun_family(response[:-1], TRANSACTION) is None
    assert stun_binding(request + b"\0", host, 56789) is None


@pytest.mark.parametrize(
    ("kind", "address"), [("A", "192.0.2.42"), ("AAAA", "2001:db8::42")]
)
def test_dns_parser_matches_question_and_address_family(
    kind: RecordType, address: str
) -> None:
    query = dns_question("probe.netpassport.test", kind, 0x1234)
    assert query[:12] == bytes.fromhex("123401000001000000000000")
    question = query[12:]
    rtype = 1 if kind == "A" else 28
    packed = ipaddress.ip_address(address).packed
    header = struct.pack("!6H", 0x1234, 0x8500, 1, 1, 0, 0)
    record = struct.pack("!HHHIH", 0xC00C, rtype, 1, 60, len(packed))
    reply = header + question + record + packed
    assert dns_answer(reply, query, kind) == DnsAnswer(0, frozenset({address}))
    assert dns_answer(
        header[:2] + b"\x85\x03\0\x01" + b"\0" * 6 + question, query, kind
    ) == DnsAnswer(3, frozenset())
    with pytest.raises(ValueError, match="match"):
        dns_answer(b"\0\0" + reply[2:], query, kind)
    with pytest.raises(ValueError, match="Truncated"):
        dns_answer(reply[:-1], query, kind)
    bad_size = header + question + record[:-2] + b"\0\x01" + packed[:1]
    with pytest.raises(ValueError, match="address length"):
        dns_answer(bad_size, query, kind)


def test_zone_validation() -> None:
    assert normalize_zone("NetPassport.TEST.") == "netpassport.test"
    with pytest.raises(ValueError, match="zone"):
        normalize_zone("https://netpassport.test/")
