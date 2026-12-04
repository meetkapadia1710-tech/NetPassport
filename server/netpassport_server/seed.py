import argparse
import hashlib
import json
from threading import Event
from time import monotonic
from urllib.request import Request, urlopen
from uuid import NAMESPACE_URL, uuid5

from netpassport.models import Status
from netpassport.upload_schema import ScanUpload


def demo_scan(label: str, asn: int, ssh: Status, udp: Status) -> ScanUpload:
    identity = f"netpassport/demo/v1/{label}"
    return ScanUpload.model_validate(
        {
            "scan_id": uuid5(NAMESPACE_URL, identity),
            "created_at": "2026-12-01T12:00:00Z",
            "duration_ms": 2400,
            "network_key": hashlib.sha256(identity.encode()).hexdigest(),
            "asn": asn,
            "label": label,
            "checks": [
                {
                    "name": "udp_quality",
                    "module": "M1",
                    "status": "ok",
                    "value": {
                        "packets_sent": 50,
                        "packets_received": 50,
                        "loss_pct": 0,
                        "latency_ms": 32,
                        "jitter_ms": 5,
                        "loss_status": "ok",
                        "latency_status": "ok",
                        "jitter_status": "ok",
                    },
                },
                {
                    "name": "captive_portal",
                    "module": "M2",
                    "status": "ok",
                    "value": {
                        "http_status": 204,
                    },
                },
                {
                    "name": "path_mtu",
                    "module": "M3",
                    "status": "ok",
                    "value": {
                        "likely_mtu_bytes": 1500,
                    },
                },
                {"name": "tcp_22", "module": "M4", "status": ssh},
                {"name": "tcp_443", "module": "M4", "status": "ok"},
                {"name": "tcp_587", "module": "M4", "status": "ok"},
                {"name": "tcp_993", "module": "M4", "status": "ok"},
                {"name": "udp_3478", "module": "M4", "status": udp},
                {"name": "stun", "module": "M5", "status": "ok"},
                {"name": "dns", "module": "M5", "status": "ok"},
                {"name": "tls_interception", "module": "M5", "status": "ok"},
            ],
        }
    )


def seed(api: str) -> dict[str, str]:
    scans = (
        demo_scan("Home studio (demo)", 64496, "ok", "ok"),
        demo_scan("Campus library (demo)", 64497, "fail", "ok"),
        demo_scan("Guest hotspot (demo)", 64498, "ok", "fail"),
    )
    ready: dict[str, str] = {}
    for scan in scans:
        request = Request(
            f"{api}/v1/scans",
            data=scan.model_dump_json(exclude_none=True).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urlopen(request, timeout=5) as response:
            slug = str(json.load(response)["slug"])
        deadline = monotonic() + 20
        pause = Event()
        while monotonic() < deadline:
            with urlopen(f"{api}/v1/reports/{slug}", timeout=5) as response:
                report = json.load(response)
            if report["status"] == "ready":
                ready[scan.label or str(scan.scan_id)] = slug
                break
            if report["status"] == "failed":
                raise RuntimeError(f"Worker failed to process demo scan {scan.scan_id}")
            pause.wait(0.1)
        else:
            raise TimeoutError(f"Demo scan {scan.scan_id} did not finish processing")
    return ready


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed synthetic NetPassport reports.")
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    args = parser.parse_args()
    print(json.dumps(seed(args.api.rstrip("/")), indent=2))


if __name__ == "__main__":
    main()
