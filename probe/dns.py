import ipaddress
import re
import struct
from dataclasses import dataclass

HEADER = struct.Struct("!6H")
A = 1
AAAA = 28
IN = 1
DEFAULT_ZONE = "netpassport.test"
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
TAMPERED = {A: "203.0.113.99", AAAA: "2001:db8::99"}


def records_for(zone: str) -> dict[str, dict[int, str]]:
    return {
        f"probe.{zone}": {A: "192.0.2.42", AAAA: "2001:db8::42"},
        f"echo.{zone}": {A: "198.51.100.42"},
    }


RECORDS = records_for(DEFAULT_ZONE)


@dataclass(frozen=True)
class Question:
    id: int
    flags: int
    name: str
    type: int
    qclass: int
    wire: bytes


def parse_question(data: bytes) -> Question | None:
    if len(data) < HEADER.size:
        return None
    transaction, flags, count, answers, authority, _additional = HEADER.unpack_from(
        data
    )
    if flags & 0xF800 or count != 1 or answers or authority:
        return None
    index = HEADER.size
    labels: list[str] = []
    while index < len(data):
        size = data[index]
        index += 1
        if size == 0:
            break
        if size > 63 or index + size > len(data) or index + size > HEADER.size + 254:
            return None
        try:
            label = data[index : index + size].decode("ascii")
        except UnicodeDecodeError:
            return None
        if "." in label:
            return None
        labels.append(label)
        index += size
    else:
        return None
    if index + 4 > len(data):
        return None
    qtype, qclass = struct.unpack_from("!HH", data, index)
    return Question(
        transaction,
        flags,
        ".".join(labels).lower(),
        qtype,
        qclass,
        data[HEADER.size : index + 4],
    )


def answer(
    question: Question,
    *,
    tamper: bool = False,
    records: dict[str, dict[int, str]] | None = None,
) -> bytes:
    known = (RECORDS if records is None else records).get(question.name)
    flags = 0x8400 | (question.flags & 0x0100)
    if question.qclass != IN:
        return HEADER.pack(question.id, flags | 4, 1, 0, 0, 0) + question.wire
    if known is None:
        return HEADER.pack(question.id, flags | 3, 1, 0, 0, 0) + question.wire
    address = known.get(question.type)
    if address is None:
        return HEADER.pack(question.id, flags, 1, 0, 0, 0) + question.wire
    if tamper:
        address = TAMPERED[question.type]
    payload = ipaddress.ip_address(address).packed
    record = struct.pack("!HHHIH", 0xC00C, question.type, IN, 60, len(payload))
    return (
        HEADER.pack(question.id, flags, 1, 1, 0, 0) + question.wire + record + payload
    )
