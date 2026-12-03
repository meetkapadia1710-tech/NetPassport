import ipaddress
import json
from collections.abc import Mapping
from dataclasses import dataclass

from probe.dns import DEFAULT_ZONE, DNS_LABEL

TCP_PORTS = (22, 25, 80, 443, 465, 587, 993, 8080)
UDP_PORTS = (53, 443, 3478, 5000)


@dataclass(frozen=True)
class Chaos:
    mode: str = "normal"
    delay_ms: int = 0
    drop_pct: int = 0

    def drops(self, roll: float) -> bool:
        return roll * 100 < self.drop_pct


NO_CHAOS = Chaos()


@dataclass(frozen=True)
class Config:
    host: str
    offset: int
    tcp_ports: tuple[int, ...]
    udp_ports: tuple[int, ...]
    dns_port: int
    http_port: int
    tls_port: int
    chaos: Mapping[str, Chaos]
    asn_resolver: str | None = None
    dns_zone: str = DEFAULT_ZONE

    def port(self, logical_port: int) -> int:
        return logical_port + self.offset

    def behavior(self, target: str) -> Chaos:
        return self.chaos.get(target, NO_CHAOS)


def parse_ports(raw: str, offset: int) -> tuple[int, ...]:
    ports = tuple(int(part.strip()) for part in raw.split(","))
    if len(set(ports)) != len(ports):
        raise ValueError("Ports must be unique")
    if any(port < 1 or port + offset > 65535 for port in ports):
        raise ValueError("Logical and offset ports must be in range 1–65535")
    return ports


def parse_chaos(raw: str, targets: Mapping[str, str]) -> dict[str, Chaos]:
    data: object = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("PROBE_CHAOS must be a JSON object")
    result: dict[str, Chaos] = {}
    for target, options in data.items():
        if not isinstance(target, str) or target not in targets:
            raise ValueError(f"Unknown chaos target: {target!r}")
        if not isinstance(options, dict) or options.keys() - {
            "mode",
            "delay_ms",
            "drop_pct",
        }:
            raise ValueError(f"Invalid chaos settings for {target}")
        kind = targets[target]
        modes = {"normal", "blackhole"}
        if kind in {"tcp", "http", "tls"}:
            modes.add("refuse")
        if kind == "tls":
            modes.add("wrong_cert")
        if kind == "dns":
            modes.add("dns_tamper")
        mode = options.get("mode", "normal")
        delay = options.get("delay_ms", 0)
        drop = options.get("drop_pct", 0)
        if not isinstance(mode, str) or mode not in modes:
            raise ValueError(f"Invalid chaos mode for {target}")
        if type(delay) is not int or not 0 <= delay <= 60_000:
            raise ValueError(f"Invalid delay_ms for {target}")
        if type(drop) is not int or not 0 <= drop <= 100:
            raise ValueError(f"Invalid drop_pct for {target}")
        if drop and kind not in {"udp", "dns"}:
            raise ValueError(f"drop_pct requires a datagram target: {target}")
        result[target] = Chaos(mode, delay, drop)
    return result


def load_config(env: Mapping[str, str]) -> Config:
    host = env.get("PROBE_HOST", "127.0.0.1")
    offset = int(env.get("PROBE_PORT_OFFSET", "0"))
    if not 0 <= offset <= 65534:
        raise ValueError("Port offset must be in range 0–65534")
    tcp_ports = parse_ports(
        env.get("PROBE_TCP_PORTS", ",".join(map(str, TCP_PORTS))), offset
    )
    udp_ports = parse_ports(
        env.get("PROBE_UDP_PORTS", ",".join(map(str, UDP_PORTS))), offset
    )
    (dns_port,) = parse_ports(env.get("PROBE_DNS_PORT", "53"), offset)
    http_port, tls_port = parse_ports(
        f"{env.get('PROBE_HTTP_PORT', '8000')},{env.get('PROBE_TLS_PORT', '8443')}",
        offset,
    )
    if http_port in tcp_ports or tls_port in tcp_ports:
        raise ValueError("HTTP and TLS ports must be distinct from TCP echo ports")
    targets = {f"tcp:{port}": "tcp" for port in tcp_ports}
    targets.update({f"udp:{port}": "udp" for port in udp_ports})
    targets.update({"dns": "dns", "http": "http", "tls": "tls"})
    chaos = parse_chaos(env.get("PROBE_CHAOS") or "{}", targets)
    raw_resolver = env.get("PROBE_ASN_RESOLVER")
    resolver = str(ipaddress.ip_address(raw_resolver)) if raw_resolver else None
    zone = env.get("PROBE_DNS_ZONE", DEFAULT_ZONE).lower().removesuffix(".")
    if (
        len(zone) > 225
        or "." not in zone
        or not all(DNS_LABEL.fullmatch(label) for label in zone.split("."))
    ):
        raise ValueError("PROBE_DNS_ZONE must be a DNS zone name")
    return Config(
        host,
        offset,
        tcp_ports,
        udp_ports,
        dns_port,
        http_port,
        tls_port,
        chaos,
        resolver,
        zone,
    )
