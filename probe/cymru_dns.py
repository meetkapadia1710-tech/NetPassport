import asyncio
import ipaddress
import secrets
import struct
from functools import partial
from pathlib import Path

from probe.asn import TxtResolver
from probe.dns import HEADER, IN

TXT = 16
RECORD = struct.Struct("!HHIH")


def txt_question(name: str, transaction: int) -> bytes:
    labels = [part.encode("ascii") for part in name.split(".")]
    if not labels or any(not 1 <= len(label) <= 63 for label in labels):
        raise ValueError("Invalid DNS name")
    wire = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    return (
        HEADER.pack(transaction, 0x0100, 1, 0, 0, 0)
        + wire
        + struct.pack("!HH", TXT, IN)
    )


def end_of_name(data: bytes, offset: int) -> int:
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
    raise ValueError("Invalid DNS record name")


def read_text(data: bytes) -> str:
    chunks = []
    offset = 0
    while offset < len(data):
        length = data[offset]
        end = offset + 1 + length
        if end > len(data):
            raise ValueError("Invalid DNS TXT data")
        chunks.append(data[offset + 1 : end])
        offset = end
    return b"".join(chunks).decode("ascii")


def parse_txt_answer(data: bytes, query: bytes) -> list[str]:
    if len(data) < len(query):
        return []
    transaction, flags, questions, answers, _, _ = HEADER.unpack_from(data)
    if (
        transaction != int.from_bytes(query[:2])
        or flags & 0xFA0F != 0x8000
        or questions != 1
        or data[HEADER.size : len(query)] != query[HEADER.size :]
    ):
        return []
    offset = len(query)
    records: list[str] = []
    question_name = query[HEADER.size : -4]
    for _ in range(answers):
        name_end = end_of_name(data, offset)
        owner = data[offset:name_end]
        if name_end + RECORD.size > len(data):
            raise ValueError("Truncated DNS record header")
        kind, record_class, _, size = RECORD.unpack_from(data, name_end)
        start = name_end + RECORD.size
        offset = start + size
        if offset > len(data):
            raise ValueError("Truncated DNS record data")
        if owner in {b"\xc0\x0c", question_name} and kind == TXT and record_class == IN:
            records.append(read_text(data[start:offset]))
    return records


class DnsReply(asyncio.DatagramProtocol):
    def __init__(self, response: asyncio.Future[bytes]) -> None:
        self.response = response

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.response.done():
            self.response.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.response.done():
            self.response.set_exception(exc)


async def query_txt(name: str, *, resolver: str, port: int = 53) -> list[str]:
    query = txt_question(name, secrets.randbelow(65536))
    loop = asyncio.get_running_loop()
    received: asyncio.Future[bytes] = loop.create_future()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: DnsReply(received), remote_addr=(resolver, port)
    )
    try:
        transport.sendto(query)
        reply = await received
    finally:
        transport.close()
    return parse_txt_answer(reply, query)


def system_resolver() -> str | None:
    try:
        contents = Path("/etc/resolv.conf").read_text(encoding="utf-8")
    except OSError:
        return None
    for line in contents.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                return str(ipaddress.ip_address(parts[1]))
            except ValueError:
                continue
    return None


def resolver_for(configured: str | None) -> TxtResolver | None:
    resolver = configured or system_resolver()
    return partial(query_txt, resolver=resolver) if resolver is not None else None
