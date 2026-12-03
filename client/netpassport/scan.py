import asyncio
from dataclasses import replace

from netpassport.checks import (
    CaptivePortalCheck,
    GatewayCheck,
    ThroughputCheck,
    UdpQualityCheck,
    WifiCheck,
)
from netpassport.m3 import AsnCheck, IPReachabilityCheck, PathMtuCheck, TracerouteCheck
from netpassport.m4 import TCP_PORTS, UDP_PORTS, TcpCheck, UdpEchoCheck
from netpassport.m5 import (
    ProbeDnsCheck,
    QuicCheck,
    StunCheck,
    SystemDns,
    SystemDnsCheck,
    TlsCheck,
    system_lookup,
)
from netpassport.models import ScanReport, utc_now
from netpassport.runner import SCAN_BUDGET, Check, OnResult, run_scan
from netpassport.transport import ProbeSettings, ProbeTarget, discover
from netpassport.verdict import assess, load_rules


def transport_application_checks(
    target: ProbeTarget,
    settings: ProbeSettings | None,
    dns_zone: str | None,
    system_resolver: SystemDns = system_lookup,
) -> list[Check]:
    host = target.address or target.host

    def port(logical: int, *, udp: bool = False) -> int | None:
        return settings.advertised_port(logical, udp=udp) if settings else None

    return [
        *(TcpCheck(host, logical, port(logical)) for logical in TCP_PORTS),
        *(
            UdpEchoCheck(host, logical, port(logical, udp=True))
            for logical in UDP_PORTS
        ),
        QuicCheck(host, port(443, udp=True)),
        StunCheck(host, port(3478, udp=True)),
        ProbeDnsCheck(host, settings),
        SystemDnsCheck(dns_zone, settings, system_resolver),
        TlsCheck(host, settings.tls_port if settings else None),
    ]


async def scan_probe(
    target: ProbeTarget,
    on_result: OnResult | None = None,
    *,
    dns_zone: str | None = None,
) -> ScanReport:
    loop = asyncio.get_running_loop()
    started = loop.time()
    created_at = utc_now()
    discovery = await discover(target)
    udp_port = None
    udp_host = target.host
    settings = None
    if discovery is not None:
        settings, udp_host = discovery
        target = replace(target, address=udp_host)
        if settings.udp_ports:
            udp_port = settings.udp_ports[-1]
    report = await run_scan(
        [
            UdpQualityCheck(udp_host, udp_port),
            ThroughputCheck(target),
            GatewayCheck(),
            CaptivePortalCheck(target),
            WifiCheck(),
            IPReachabilityCheck(target, 4),
            IPReachabilityCheck(target, 6),
            PathMtuCheck(target),
            TracerouteCheck(target),
            AsnCheck(target),
            # TODO: NAT type.
            *transport_application_checks(target, settings, dns_zone),
        ],
        budget=max(0, SCAN_BUDGET - (loop.time() - started)),
        on_result=on_result,
    )
    report.created_at = created_at
    report.duration_ms = round((loop.time() - started) * 1000)
    report.assessment = assess(report.checks, load_rules())
    return report
