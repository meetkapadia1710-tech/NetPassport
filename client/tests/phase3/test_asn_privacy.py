import asyncio
import json

import pytest

from netpassport.m3 import AsnCheck
from netpassport.models import CheckEntry, ScanReport
from netpassport.transport import HTTP_PATH, HttpResponse, ProbeTarget
from netpassport.upload_preview import ASN_DISCLOSURE, build_asn_upload_payload

pytestmark = pytest.mark.unit
TARGET = ProbeTarget("localhost", 18000)
PUBLIC_IP = "93.184.216.87"


def test_client_contacts_owned_probe_and_keeps_only_asn_fields() -> None:
    async def request(
        target: ProbeTarget, path: HTTP_PATH, body: bytes | None
    ) -> HttpResponse:
        assert (target, path, body) == (TARGET, "/v1/probe/asn", None)
        data = {
            "asn": 64496,
            "asn_name": "Example Network",
            "country": "US",
            "public_ip": PUBLIC_IP,
        }
        return HttpResponse(200, {}, json.dumps(data).encode())

    result = asyncio.run(AsnCheck(TARGET, request).run())
    assert result.status == "ok"
    assert result.value == {
        "asn": 64496,
        "asn_name": "Example Network",
        "country": "US",
    }
    assert PUBLIC_IP not in result.model_dump_json()


@pytest.mark.parametrize(
    "failure",
    [ConnectionError(PUBLIC_IP), TimeoutError(PUBLIC_IP), HttpResponse(502, {}, b"")],
)
def test_asn_errors_return_unknown_skip(failure: OSError | HttpResponse) -> None:
    async def request(
        target: ProbeTarget, path: HTTP_PATH, body: bytes | None
    ) -> HttpResponse:
        if isinstance(failure, OSError):
            raise failure
        return failure

    result = asyncio.run(AsnCheck(TARGET, request).run())
    assert result.status == "skip"
    assert result.value == {"asn": "unknown"}
    assert PUBLIC_IP not in result.model_dump_json()


def test_asn_upload_payload_allowlists_only_the_number() -> None:
    report = ScanReport(
        duration_ms=0,
        checks=[
            CheckEntry(
                name="asn",
                module="M3",
                status="ok",
                value={
                    "asn": 64496,
                    "asn_name": "Example Network",
                    "country": "US",
                    "public_ip": PUBLIC_IP,
                    "prefix": "93.184.216.0/24",
                },
            ),
            CheckEntry(
                name="traceroute",
                module="M3",
                status="ok",
                value={"hops": [{"host": PUBLIC_IP}]},
            ),
        ],
    )
    payload = build_asn_upload_payload(report)
    assert payload == {"asn": 64496}
    assert PUBLIC_IP not in json.dumps(payload)
    assert "93.184.216.0/24" not in json.dumps(payload)
    assert "Your IP is not stored" in ASN_DISCLOSURE
    assert build_asn_upload_payload(ScanReport(duration_ms=0, checks=[])) == {
        "asn": "unknown"
    }
