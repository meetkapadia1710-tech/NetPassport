import asyncio

import pytest

from netpassport.models import AppId, VerdictStatus
from netpassport.scan import scan_probe
from netpassport.transport import ProbeTarget


@pytest.mark.integration
def test_scan_report_carries_assessment_from_clean_compose_probe() -> None:
    report = asyncio.run(scan_probe(ProbeTarget("127.0.0.1", 18000)))
    assert report.assessment is not None
    checks = {entry.name: entry for entry in report.checks}
    for name in (
        "tcp_22",
        "tcp_587",
        "tcp_993",
        "tcp_443",
        "udp_quality",
        "udp_3478",
        "stun",
        "dns",
        "tls_interception",
    ):
        assert checks[name].status == "ok", checks[name]
    assert 94 <= report.assessment.score <= 100
    verdicts = {item.app: item for item in report.assessment.verdicts}
    expected: dict[AppId, VerdictStatus] = {
        "git_ssh": "ok",
        "email": "ok",
        "video_call": "ok",
        "exam_portal": "ok",
    }
    assert {app: verdicts[app].status for app in expected} == expected
    assert len(verdicts) == 5
