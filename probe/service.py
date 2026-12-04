import asyncio
import hashlib
import random
import socket
import ssl
import struct
import sys
from collections.abc import Callable, Coroutine
from contextlib import AsyncExitStack, suppress
from pathlib import Path
from typing import Any

from probe import dns
from probe.application_wire import quic_negotiation, stun_binding
from probe.asn import AsnLookup
from probe.config import Chaos, Config
from probe.cymru_dns import resolver_for
from probe.http import serve_http
from probe.network_group import deployment_salt

CERT_DIR = Path(__file__).with_name("certs")
CERT = CERT_DIR / "probe.pem"
WRONG_CERT = CERT_DIR / "wrong.pem"
Address = tuple[str, int] | tuple[str, int, int, int]
ConnectionHandler = Callable[
    [asyncio.StreamReader, asyncio.StreamWriter], Coroutine[Any, Any, None]
]


def fingerprint(cert: Path) -> str:
    der = ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))
    return hashlib.sha256(der).hexdigest()


def public_config(config: Config) -> dict[str, object]:
    return {
        "port_offset": config.offset,
        "tcp_ports": [config.port(port) for port in config.tcp_ports],
        "udp_ports": [config.port(port) for port in config.udp_ports],
        "dns_port": config.port(config.dns_port),
        "dns_zone": config.dns_zone,
        "http_port": config.port(config.http_port),
        "tls_port": config.port(config.tls_port),
        "tls_fingerprint_sha256": fingerprint(CERT),
        "dns_records": {
            name: {
                ("A" if kind == dns.A else "AAAA"): ip for kind, ip in records.items()
            }
            for name, records in dns.records_for(config.dns_zone).items()
        },
    }


def reset_connection(writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("socket")
    layout = "HH" if sys.platform == "win32" else "ii"
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(layout, 1, 0))
    writer.transport.abort()


def make_handler(chaos: Chaos, content: ConnectionHandler) -> ConnectionHandler:
    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            if chaos.delay_ms:
                await asyncio.sleep(chaos.delay_ms / 1000)
            if chaos.mode == "refuse":
                reset_connection(writer)
            elif chaos.mode == "blackhole":
                while await reader.read(65536):
                    pass
            else:
                await content(reader, writer)
        except ConnectionError:
            return
        finally:
            writer.close()
            with suppress(ConnectionError):
                await writer.wait_closed()

    return handle


async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while chunk := await reader.read(65536):
        writer.write(chunk)
        await writer.drain()


class DatagramProbe(asyncio.DatagramProtocol):
    def __init__(
        self,
        echo_chaos: Chaos | None,
        dns_chaos: Chaos | None,
        port: int,
        records: dict[str, dict[int, str]],
    ) -> None:
        self.echo_chaos = echo_chaos
        self.dns_chaos = dns_chaos
        self.port = port
        self.records = records
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.DatagramTransport)
        self.transport = transport

    def send(self, data: bytes, address: Address) -> None:
        if self.transport is not None and not self.transport.is_closing():
            self.transport.sendto(data, address)

    def datagram_received(self, data: bytes, addr: Address) -> None:
        question = dns.parse_question(data) if self.dns_chaos is not None else None
        chaos = self.dns_chaos if question is not None else self.echo_chaos
        if chaos is None or chaos.mode == "blackhole" or chaos.drops(random.random()):
            return
        payload = data
        if question is not None:
            payload = dns.answer(
                question, tamper=chaos.mode == "dns_tamper", records=self.records
            )
        elif self.port == 443:
            payload = quic_negotiation(data) or data
        elif self.port == 3478:
            payload = stun_binding(data, addr[0], addr[1]) or data
        if chaos.delay_ms:
            asyncio.get_running_loop().call_later(
                chaos.delay_ms / 1000, self.send, payload, addr
            )
        else:
            self.send(payload, addr)


async def run(config: Config) -> None:
    metadata = public_config(config)
    records = dns.records_for(config.dns_zone)
    asn_lookup = AsnLookup(resolver_for(config.asn_resolver))
    network_salt = deployment_salt()

    async def http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await serve_http(reader, writer, metadata, asn_lookup, network_salt)

    async with AsyncExitStack() as stack:
        for port in config.tcp_ports:
            handler = make_handler(config.behavior(f"tcp:{port}"), echo)
            await stack.enter_async_context(
                await asyncio.start_server(handler, config.host, config.port(port))
            )

        http_handler = make_handler(config.behavior("http"), http)
        await stack.enter_async_context(
            await asyncio.start_server(
                http_handler, config.host, config.port(config.http_port), limit=8192
            )
        )
        tls_chaos = config.behavior("tls")
        tls_context = None
        if tls_chaos.mode not in {"refuse", "blackhole"}:
            cert = WRONG_CERT if tls_chaos.mode == "wrong_cert" else CERT
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.load_cert_chain(cert, cert.with_suffix(".key"))
        await stack.enter_async_context(
            await asyncio.start_server(
                make_handler(tls_chaos, http),
                config.host,
                config.port(config.tls_port),
                ssl=tls_context,
                limit=8192,
            )
        )

        loop = asyncio.get_running_loop()
        for port in sorted({*config.udp_ports, config.dns_port}):
            echo_chaos = (
                config.behavior(f"udp:{port}") if port in config.udp_ports else None
            )
            dns_chaos = config.behavior("dns") if port == config.dns_port else None
            protocol = DatagramProbe(echo_chaos, dns_chaos, port, records)
            transport, _ = await loop.create_datagram_endpoint(
                lambda: protocol, local_addr=(config.host, config.port(port))
            )
            stack.callback(transport.close)
        await asyncio.Event().wait()
