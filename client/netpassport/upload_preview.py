from typing import Literal

from netpassport.models import ScanReport

ASN_DISCLOSURE = (
    "The probe looks up your ISP network. Your IP is not stored. "
    "Team Cymru receives only your network prefix."
)


def build_asn_upload_payload(report: ScanReport) -> dict[str, int | Literal["unknown"]]:
    for check in report.checks:
        if check.name == "asn" and check.module == "M3" and check.status == "ok":
            value = check.value.get("asn")
            if type(value) is int and 0 < value < 4_294_967_295:
                return {"asn": value}
    return {"asn": "unknown"}
