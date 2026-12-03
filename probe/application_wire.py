import ipaddress
import struct

QUIC_TEST_VERSION = 0x0A0A0A0A
STUN_COOKIE = 0x2112A442
STUN_HEADER = struct.Struct("!HHI12s")


def quic_negotiation(data: bytes) -> bytes | None:
    if len(data) < 1200 or data[0] & 0xC0 != 0xC0:
        return None
    if int.from_bytes(data[1:5]) != QUIC_TEST_VERSION:
        return None
    dest_length = data[5]
    source_length_offset = 6 + dest_length
    source_length = data[source_length_offset]
    if not 1 <= dest_length <= 20 or not 1 <= source_length <= 20:
        return None
    dest = data[6:source_length_offset]
    source = data[source_length_offset + 1 : source_length_offset + 1 + source_length]
    return (
        b"\xc0\0\0\0\0"
        + bytes([source_length])
        + source
        + bytes([dest_length])
        + dest
        + struct.pack("!I", 1)
    )


def stun_binding(data: bytes, host: str, port: int) -> bytes | None:
    if len(data) != STUN_HEADER.size:
        return None
    kind, length, cookie, transaction = STUN_HEADER.unpack(data)
    if (kind, length, cookie) != (0x0001, 0, STUN_COOKIE):
        return None
    address = ipaddress.ip_address(host)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    key = struct.pack("!I", cookie) + transaction
    encoded = bytes(byte ^ key[index] for index, byte in enumerate(address.packed))
    mapped = struct.pack(
        "!BBH", 0, 1 if address.version == 4 else 2, port ^ (cookie >> 16)
    )
    attribute = (
        struct.pack("!HH", 0x0020, len(mapped) + len(encoded)) + mapped + encoded
    )
    return STUN_HEADER.pack(0x0101, len(attribute), cookie, transaction) + attribute
