import ipaddress
import struct
from dataclasses import dataclass
from typing import Literal

from netpassport.transport import DNS_LABEL

QUIC_TEST_VERSION = 0x0A0A0A0A
STUN_COOKIE = 0x2112A442
STUN_HEADER = struct.Struct("!HHI12s")
DNS_HEADER = struct.Struct("!6H")
DNS_RECORD = struct.Struct("!HHIH")
RecordType = Literal["A", "AAAA"]
RECORD_TYPES: dict[RecordType, int] = {"A": 1, "AAAA": 28}


def quic_initial(destination: bytes, source: bytes) -> bytes:
    header = (
        b"\xc0"
        + struct.pack("!I", QUIC_TEST_VERSION)
        + bytes([len(destination)])
        + destination
        + bytes([len(source)])
        + source
    )
    return header.ljust(1200, b"\0")


def valid_quic_negotiation(data: bytes, destination: bytes, source: bytes) -> bool:
    prefix = (
        b"\0\0\0\0"
        + bytes([len(source)])
        + source
        + bytes([len(destination)])
        + destination
    )
    if not data or not data[0] & 0x80 or not data[1:].startswith(prefix):
        return False
    versions = data[1 + len(prefix) :]
    if not versions or len(versions) % 4:
        return False
    advertised = {value for (value,) in struct.iter_unpack("!I", versions)}
    return 1 in advertised and QUIC_TEST_VERSION not in advertised


def stun_request(transaction: bytes) -> bytes:
    return STUN_HEADER.pack(0x0001, 0, STUN_COOKIE, transaction)


def stun_family(data: bytes, transaction: bytes) -> str | None:
    if len(data) < STUN_HEADER.size:
        return None
    kind, size, cookie, actual = STUN_HEADER.unpack_from(data)
    if (kind, cookie, actual) != (0x0101, STUN_COOKIE, transaction):
        return None
    if len(data) != STUN_HEADER.size + size or size % 4:
        return None
    offset = STUN_HEADER.size
    mapped = None
    while offset + 4 <= len(data):
        attribute, length = struct.unpack_from("!HH", data, offset)
        end = offset + 4 + length
        padded = offset + 4 + ((length + 3) // 4) * 4
        if padded > len(data):
            return None
        if attribute == 0x0020 and mapped is None:
            value = data[offset + 4 : end]
            if length < 4 or not (int.from_bytes(value[2:4]) ^ (cookie >> 16)):
                return None
            if value[1] == 1 and length == 8:
                mapped = "IPv4"
            elif value[1] == 2 and length == 20:
                mapped = "IPv6"
            else:
                return None
        offset = padded
    return mapped


def normalize_zone(zone: str) -> str:
    name = zone.lower().removesuffix(".")
    if (
        len(name) > 225
        or "." not in name
        or not all(DNS_LABEL.fullmatch(label) for label in name.split("."))
    ):
        raise ValueError("Enter a DNS zone that you control.")
    return name


def dns_question(name: str, kind: RecordType, transaction: int) -> bytes:
    labels = name.split(".")
    if len(name) > 253 or not all(DNS_LABEL.fullmatch(label) for label in labels):
        raise ValueError("Invalid DNS question name")
    wire = (
        b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels)
        + b"\0"
    )
    header = DNS_HEADER.pack(transaction, 0x0100, 1, 0, 0, 0)
    return header + wire + struct.pack("!HH", RECORD_TYPES[kind], 1)


def dns_name_end(data: bytes, offset: int) -> int:
    while offset < len(data):
        length = data[offset]
        offset += 1
        if length == 0:
            return offset
        if length & 0xC0 == 0xC0 and offset < len(data):
            return offset + 1
        if length > 63:
            break
        offset += length
    raise ValueError("Invalid DNS answer name")


@dataclass(frozen=True)
class DnsAnswer:
    rcode: int
    addresses: frozenset[str]


def dns_answer(data: bytes, question: bytes, kind: RecordType) -> DnsAnswer:
    if len(data) < len(question):
        raise ValueError("Truncated DNS question")
    ident, flags, questions, answers, _, _ = DNS_HEADER.unpack_from(data)
    if (
        ident != int.from_bytes(question[:2])
        or flags & 0xFA00 != 0x8000
        or questions != 1
        or data[DNS_HEADER.size : len(question)] != question[DNS_HEADER.size :]
    ):
        raise ValueError("DNS response does not match the query")
    addresses: set[str] = set()
    offset = len(question)
    record_kind = RECORD_TYPES[kind]
    qname = question[DNS_HEADER.size : -4]
    for _ in range(answers):
        name_end = dns_name_end(data, offset)
        owner = data[offset:name_end]
        if name_end + DNS_RECORD.size > len(data):
            raise ValueError("Truncated DNS record")
        rtype, rclass, _, length = DNS_RECORD.unpack_from(data, name_end)
        start = name_end + DNS_RECORD.size
        offset = start + length
        if offset > len(data):
            raise ValueError("Truncated DNS record data")
        if rtype == record_kind and rclass == 1 and owner in {qname, b"\xc0\x0c"}:
            if length != (4 if kind == "A" else 16):
                raise ValueError("DNS address length does not match the record type")
            addresses.add(str(ipaddress.ip_address(data[start:offset])))
    return DnsAnswer(flags & 0x0F, frozenset(addresses))
