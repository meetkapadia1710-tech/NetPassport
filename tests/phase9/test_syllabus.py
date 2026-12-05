import asyncio
import re
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from netpassport import scan
from netpassport.models import Module, ScanReport
from netpassport.runner import Check
from netpassport.transport import ProbeTarget

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[2]


def test_syllabus_matches_checks_registered_by_the_scanner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registered: dict[str, Module] = {}

    async def capture(checks: list[Check], **options: object) -> ScanReport:
        registered.update((check.name, check.module) for check in checks)
        return ScanReport(duration_ms=0, checks=[])

    monkeypatch.setattr(scan, "fetch_api_probe_config", AsyncMock(return_value=None))
    monkeypatch.setattr(scan, "discover", AsyncMock(return_value=None))
    monkeypatch.setattr(scan, "run_scan", capture)
    asyncio.run(scan.scan_probe(ProbeTarget.from_host("localhost", None)))

    mapping = (ROOT / "docs" / "SYLLABUS_MAPPING.md").read_text(encoding="utf-8")
    documented: dict[str, str] = {}
    for module, cells in re.findall(r"^\| (M[1-5]) \| ([^|]+) \|", mapping, re.M):
        for name in re.findall(r"`([a-z_0-9]+)`", cells):
            assert name not in documented, f"{name} appears more than once"
            documented[name] = module
    assert registered == documented
