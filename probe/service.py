import asyncio
import hashlib
import os
import random
import re
import socket
import ssl
import struct
import subprocess
import sys
from collections.abc import Callable, Coroutine, Mapping
from contextlib import AsyncExitStack, suppress
from pathlib import Path
from tempfile import NamedTemporaryFile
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
DEFAULT_PRODUCTION_CERT = Path("/var/lib/netpassport/probe-tls.pem")
DEFAULT_PRODUCTION_KEY = Path("/var/lib/netpassport/probe-tls.key")
FIXTURE_FINGERPRINTS = frozenset(
    {
        "111cbd2f5807fcdab7b85d67f72e152f5fdec2d47b2b2b7f1563b42486d1d9ab",
        "9884e150f5b3018fb8f67c177f20bbdf11ef69e30fc782da223831a581d7454e",
    }
)
# Clients send from ephemeral ports. Lower source ports belong to services.
LOWEST_CLIENT_PORT = 1024
COMMON_NAME = re.compile(r"[A-Za-z0-9.-]{1,64}")
Address = tuple[str, int] | tuple[str, int, int, int]
ConnectionHandler = Callable[
    [asyncio.StreamReader, asyncio.StreamWriter], Coroutine[Any, Any, None]
]


def is_production(env: Mapping[str, str] = os.environ) -> bool:
    return env.get("NETPASSPORT_ENV", "").strip().lower() == "production"


def fingerprint(cert: Path) -> str:
    der = ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))
    return hashlib.sha256(der).hexdigest()


def generate_self_signed_cert(
    cert_path: Path, key_path: Path, *, common_name: str = "netpassport-probe"
) -> None:
    subject_cn = common_name.strip() or "netpassport-probe"
    if COMMON_NAME.fullmatch(subject_cn) is None:
        raise ValueError("Invalid PROBE_TLS_CN value.")
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    with (
        NamedTemporaryFile(dir=cert_path.parent, suffix=".pem", delete=False) as c_tmp,
        NamedTemporaryFile(dir=key_path.parent, suffix=".key", delete=False) as k_tmp,
    ):
        tmp_cert = Path(c_tmp.name)
        tmp_key = Path(k_tmp.name)
    try:
        os.chmod(tmp_key, 0o600)
        result = subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "3650",
                "-subj",
                f"/CN={subject_cn}",
                "-keyout",
                str(tmp_key),
                "-out",
                str(tmp_cert),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            raise ValueError(f"Could not generate probe TLS certificate: {detail}")
        os.chmod(tmp_key, 0o600)
        os.replace(tmp_key, key_path)
        os.replace(tmp_cert, cert_path)
    finally:
        tmp_key.unlink(missing_ok=True)
        tmp_cert.unlink(missing_ok=True)


def resolve_tls_material(env: Mapping[str, str] = os.environ) -> tuple[Path, Path]:
    production = is_production(env)
    cert_env = env.get("PROBE_TLS_CERT_FILE", "").strip()
    key_env = env.get("PROBE_TLS_KEY_FILE", "").strip()
    if bool(cert_env) != bool(key_env):
        raise ValueError("Set both PROBE_TLS_CERT_FILE and PROBE_TLS_KEY_FILE.")
    if cert_env and key_env:
        cert_path = Path(cert_env).expanduser()
        key_path = Path(key_env).expanduser()
    elif production:
        cert_path = DEFAULT_PRODUCTION_CERT
        key_path = DEFAULT_PRODUCTION_KEY
    else:
        cert_path = CERT
        key_path = CERT.with_suffix(".key")

    if production:
        cert_exists = cert_path.is_file()
        key_exists = key_path.is_file()
        if cert_exists != key_exists:
            raise ValueError(
                "Both probe TLS certificate and private key must exist together."
            )
        if not cert_exists:
            generate_self_signed_cert(
                cert_path,
                key_path,
                common_name=env.get("PROBE_TLS_CN", "netpassport-probe"),
            )
        cert_fp = fingerprint(cert_path)
        if cert_fp in FIXTURE_FINGERPRINTS:
            raise ValueError(
                "Refusing to start in production mode with the committed "
                f"test fixture certificate ({cert_fp}). Generate a fresh "
                "private key and certificate instead."
            )
    return cert_path, key_path


def public_config(config: Config, cert_path: Path = CERT) -> dict[str, object]:
    return {
        "port_offset": config.offset,
        "tcp_ports": [config.port(port) for port in config.tcp_ports],
        "udp_ports": [config.port(port) for port in config.udp_ports],
        "dns_port": config.port(config.dns_port),
        "dns_zone": config.dns_zone,
        "http_port": config.port(config.http_port),
        "tls_port": config.port(config.tls_port),
        "tls_fingerprint_sha256": fingerprint(cert_path),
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
        service_ports: frozenset[int],
    ) -> None:
        self.service_ports = service_ports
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
        if question is None and (
            addr[1] < LOWEST_CLIENT_PORT or addr[1] in self.service_ports
        ):
            # A forged source port could aim an echo at another responder, and
            # the two would then answer each other without end.
            return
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


async def run(config: Config, env: Mapping[str, str] = os.environ) -> None:
    production = is_production(env)
    tls_chaos = config.behavior("tls")
    if production and tls_chaos.mode == "wrong_cert":
        raise ValueError("Chaos mode wrong_cert is not allowed in production mode.")
    cert_path, key_path = resolve_tls_material(env)
    tls_context = None
    if tls_chaos.mode not in {"refuse", "blackhole"}:
        active_cert = WRONG_CERT if tls_chaos.mode == "wrong_cert" else cert_path
        active_key = (
            WRONG_CERT.with_suffix(".key")
            if tls_chaos.mode == "wrong_cert"
            else key_path
        )
        tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_context.load_cert_chain(active_cert, active_key)

    metadata = public_config(config, cert_path=cert_path)
    records = dns.records_for(config.dns_zone)
    asn_lookup = AsnLookup(resolver_for(config.asn_resolver))
    network_salt = deployment_salt(env)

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
        datagram_ports = sorted({*config.udp_ports, config.dns_port})
        service_ports = frozenset(config.port(port) for port in datagram_ports)
        for port in datagram_ports:
            echo_chaos = (
                config.behavior(f"udp:{port}") if port in config.udp_ports else None
            )
            dns_chaos = config.behavior("dns") if port == config.dns_port else None
            protocol = DatagramProbe(
                echo_chaos, dns_chaos, port, records, service_ports
            )
            transport, _ = await loop.create_datagram_endpoint(
                lambda: protocol, local_addr=(config.host, config.port(port))
            )
            stack.callback(transport.close)
        await asyncio.Event().wait()
