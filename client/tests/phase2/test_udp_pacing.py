import asyncio
from collections.abc import Callable
from unittest.mock import Mock

import pytest

from netpassport.transport import EchoProtocol, udp_echo_samples

pytestmark = pytest.mark.unit


def test_udp_samples_pace_each_send_from_the_previous_send(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []

    async def measure() -> list[float | None]:
        async def endpoint(
            factory: Callable[[], EchoProtocol], *, remote_addr: tuple[str, int]
        ) -> tuple[Mock, EchoProtocol]:
            assert remote_addr == ("127.0.0.1", 15000)
            protocol = factory()

            def send(payload: bytes) -> None:
                events.append("send")
                protocol.datagram_received(payload, remote_addr)

            return Mock(sendto=send), protocol

        async def pace(delay: float) -> None:
            assert delay == 0.02
            events.append("pace")

        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, "create_datagram_endpoint", endpoint)
        monkeypatch.setattr(asyncio, "sleep", pace)
        return await udp_echo_samples("127.0.0.1", 15000, 3)

    assert all(sample is not None for sample in asyncio.run(measure()))
    assert events == ["send", "pace", "send", "pace", "send"]
