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
from netpassport.transport import (
    DEFAULT_API,
    ProbeSettings,
    ProbeTarget,
    api_base,
    discover,
    fetch_api_probe_config,
)
from netpassport.verdict import assess, load_rules


class ProbeMismatch(ValueError):
    """The API describes a different probe from the one being scanned."""


def transport_application_checks(
    target: ProbeTarget,
    settings: ProbeSettings | None,
    dns_zone: str | None,
    system_resolver: SystemDns = system_lookup,
    *,
    expected_fingerprint: str | None = None,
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
        TlsCheck(
            host,
            settings.tls_port if settings else None,
            expected_fingerprint=expected_fingerprint,
        ),
    ]


async def scan_probe(
    target: ProbeTarget,
    on_result: OnResult | None = None,
    *,
    dns_zone: str | None = None,
    api_url: str | None = DEFAULT_API,
) -> ScanReport:
    loop = asyncio.get_running_loop()
    started = loop.time()
    created_at = utc_now()
    api_settings = (
        await fetch_api_probe_config(api_base(api_url))
        if api_url is not None
        else None
    )
    if (
        not target.is_loopback
        and api_settings is not None
        and api_settings.http_port not in {None, target.port}
    ):
        # Its ports and fingerprint would make a healthy network look blocked.
        raise ProbeMismatch(
            f"The API at {api_url} describes a probe on port "
            f"{api_settings.http_port}, but this scan targets port {target.port}. "
            "Use the API deployed with this probe."
        )
    expected_fingerprint = (
        api_settings.trusted_fingerprint() if api_settings is not None else None
    )
    udp_port = None
    udp_host = target.host
    settings = api_settings
    if target.is_loopback:
        discovery = await discover(target)
        if discovery is not None:
            local_settings, udp_host = discovery
            target = replace(target, address=udp_host)
            if settings is None or (
                local_settings.http_port is not None
                and settings.http_port != target.port
            ):
                settings = local_settings
    if settings is not None and settings.udp_ports:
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
            *transport_application_checks(
                target, settings, dns_zone, expected_fingerprint=expected_fingerprint
            ),
        ],
        budget=max(0, SCAN_BUDGET - (loop.time() - started)),
        on_result=on_result,
    )
    report.created_at = created_at
    report.duration_ms = round((loop.time() - started) * 1000)
    report.assessment = assess(report.checks, load_rules())
    return report
