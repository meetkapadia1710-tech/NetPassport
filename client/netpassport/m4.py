import asyncio
import secrets
from abc import abstractmethod
from collections.abc import Awaitable, Callable
from contextlib import suppress
from time import perf_counter

from pydantic import JsonValue

from netpassport.models import CheckResult
from netpassport.runner import Check
from netpassport.transport import exchange_udp

TCP_PORTS = (22, 25, 465, 587, 80, 443, 993)
UDP_PORTS = (53, 443, 3478, 5000)
IO_TIMEOUT = 2.0
TcpEcho = Callable[[str, int, bytes], Awaitable[tuple[float, bytes]]]
Datagram = Callable[[str, int, bytes], Awaitable[bytes]]
ValidateReply = Callable[[bytes], dict[str, JsonValue] | None]


async def tcp_echo(host: str, port: int, payload: bytes) -> tuple[float, bytes]:
    started = perf_counter()
    reader, writer = await asyncio.open_connection(host, port)
    handshake_ms = (perf_counter() - started) * 1000
    try:
        writer.write(payload)
        await writer.drain()
        return handshake_ms, await reader.readexactly(len(payload))
    finally:
        writer.close()
        with suppress(ConnectionError):
            await writer.wait_closed()


class TcpCheck(Check):
    module = "M4"
    timeout = 4.0

    def __init__(
        self, host: str, logical_port: int, port: int | None, probe: TcpEcho = tcp_echo
    ) -> None:
        self.name = f"tcp_{logical_port}"
        self.host = host
        self.port = port
        self.probe = probe

    async def run(self) -> CheckResult:
        if self.port is None:
            return CheckResult(
                status="skip", error="TCP port is not advertised by the probe."
            )
        payload = b"NP-TCP-" + secrets.token_bytes(16)
        try:
            async with asyncio.timeout(IO_TIMEOUT):
                handshake, reply = await self.probe(self.host, self.port, payload)
        except TimeoutError:
            return CheckResult(status="fail", value={"reason": "timeout"})
        except ConnectionError:
            return CheckResult(status="fail", value={"reason": "refused"})
        except asyncio.IncompleteReadError as error:
            reason = "unexpected_echo" if error.partial else "refused"
            return CheckResult(status="fail", value={"reason": reason})
        except OSError:
            return CheckResult(status="fail", value={"reason": "unreachable"})
        if reply != payload:
            return CheckResult(status="fail", value={"reason": "unexpected_echo"})
        return CheckResult(
            status="ok",
            value={
                "handshake_ms": round(handshake, 2),
                "possible_retransmit": handshake >= 300,
            },
        )


class DatagramCheck(Check):
    timeout = 4.0

    def __init__(
        self, host: str, port: int | None, exchange: Datagram = exchange_udp
    ) -> None:
        self.host = host
        self.port = port
        self.exchange = exchange

    @abstractmethod
    def packet(self) -> tuple[bytes, ValidateReply]:
        """Build a request and its response validator."""

    async def run(self) -> CheckResult:
        if self.port is None:
            return CheckResult(
                status="skip", error="UDP port is not advertised by the probe."
            )
        packet, validate = self.packet()
        try:
            async with asyncio.timeout(IO_TIMEOUT):
                reply = await self.exchange(self.host, self.port, packet)
        except TimeoutError:
            return CheckResult(status="fail", value={"reason": "timeout"})
        except OSError:
            return CheckResult(status="fail", value={"reason": "unreachable"})
        result = validate(reply)
        if result is None:
            return CheckResult(status="fail", value={"reason": "unexpected_reply"})
        return CheckResult(status="ok", value=result)


class UdpEchoCheck(DatagramCheck):
    module = "M4"

    def __init__(
        self,
        host: str,
        logical_port: int,
        port: int | None,
        exchange: Datagram = exchange_udp,
    ) -> None:
        super().__init__(host, port, exchange)
        self.name = f"udp_{logical_port}"

    def packet(self) -> tuple[bytes, ValidateReply]:
        payload = b"NP\x80\0" + secrets.token_bytes(16)

        def validate(reply: bytes) -> dict[str, JsonValue] | None:
            return {"echoed": True} if reply == payload else None

        return payload, validate
