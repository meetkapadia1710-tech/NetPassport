import struct

import pytest

from probe.dns import answer, parse_question

QUERY = bytes.fromhex("123401000001000000000000") + (
    b"\x05Probe\x0bnetpassport\x04test\x00\x00\x01\x00\x01"
)


@pytest.mark.unit
def test_case_insensitive_dns_question_and_reply() -> None:
    question = parse_question(QUERY)
    assert question is not None
    assert question.name == "probe.netpassport.test"
    reply = answer(question)
    assert struct.unpack_from("!6H", reply) == (0x1234, 0x8500, 1, 1, 0, 0)
    assert reply[12 : len(QUERY)] == QUERY[12:]
    assert reply[-4:] == bytes([192, 0, 2, 42])
    assert answer(question, tamper=True)[-4:] == bytes([203, 0, 113, 99])


@pytest.mark.unit
@pytest.mark.parametrize(
    "packet", [b"", QUERY[:20], QUERY[:12] + b"\xc0\x0c" + QUERY[-4:]]
)
def test_invalid_dns_packets_are_left_to_udp_echo(packet: bytes) -> None:
    assert parse_question(packet) is None


@pytest.mark.unit
def test_nxdomain_and_known_name_without_requested_type() -> None:
    unknown = parse_question(QUERY.replace(b"Probe", b"Other"))
    mx = parse_question(QUERY[:-4] + b"\x00\x0f\x00\x01")
    assert unknown is not None and mx is not None
    assert struct.unpack_from("!6H", answer(unknown))[1:4] == (0x8503, 1, 0)
    assert struct.unpack_from("!6H", answer(mx))[1:4] == (0x8500, 1, 0)
