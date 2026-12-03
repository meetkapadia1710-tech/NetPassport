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
from netpassport.models import ScanReport, utc_now
from netpassport.runner import SCAN_BUDGET, OnResult, run_scan
from netpassport.transport import ProbeTarget, discover


async def scan_probe(
    target: ProbeTarget, on_result: OnResult | None = None
) -> ScanReport:
    loop = asyncio.get_running_loop()
    started = loop.time()
    created_at = utc_now()
    discovery = await discover(target)
    udp_port = None
    udp_host = target.host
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
        ],
        budget=max(0, SCAN_BUDGET - (loop.time() - started)),
        on_result=on_result,
    )
    report.created_at = created_at
    report.duration_ms = round((loop.time() - started) * 1000)
    return report
