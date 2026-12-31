import asyncio
from unittest.mock import Mock

import pytest

from probe.config import NO_CHAOS
from probe.dns import RECORDS, answer, parse_question
from probe.service import DatagramProbe

pytestmark = pytest.mark.unit
SERVICE_PORTS = frozenset({53, 443, 3478, 5000})
QUERY = bytes.fromhex("123401000001000000000000") + (
    b"\x05probe\x0bnetpassport\x04test\x00\x00\x01\x00\x01"
)


def replies(data: bytes, source_port: int, port: int = 53) -> list[bytes]:
    probe = DatagramProbe(NO_CHAOS, NO_CHAOS, port, RECORDS, SERVICE_PORTS)
    transport = Mock(spec=asyncio.DatagramTransport)
    transport.is_closing.return_value = False
    probe.connection_made(transport)
    probe.datagram_received(data, ("192.0.2.7", source_port))
    return [call.args[0] for call in transport.sendto.call_args_list]


@pytest.mark.parametrize("source_port", [1024, 5001, 49_152, 65_535])
def test_client_ports_still_get_an_echo(source_port: int) -> None:
    assert replies(b"NP echo", source_port) == [b"NP echo"]


@pytest.mark.parametrize("source_port", [7, 19, 53, 443, 1023, 3478, 5000])
def test_datagrams_from_another_service_are_not_echoed(source_port: int) -> None:
    assert replies(b"NP echo", source_port) == []


def test_dns_queries_from_port_53_are_answered_but_answers_are_not_echoed() -> None:
    question = parse_question(QUERY)
    assert question is not None
    reply = answer(question)
    assert replies(QUERY, 53) == [reply]
    assert replies(reply, 53) == []
