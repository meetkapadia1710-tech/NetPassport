import asyncio
from collections.abc import Awaitable, Callable

import pytest

from netpassport.models import CheckEntry, CheckResult, ScanReport
from netpassport.runner import Check, run_scan

pytestmark = pytest.mark.unit


class StubCheck(Check):
    module = "M1"

    def __init__(
        self,
        name: str,
        action: Callable[[], Awaitable[CheckResult]],
        timeout: float = 1,
    ) -> None:
        self.name = name
        self.action = action
        self.timeout = timeout

    async def run(self) -> CheckResult:
        return await self.action()


async def succeeds() -> CheckResult:
    return CheckResult(status="ok", value={"count": 1})


def test_check_exception_stays_local_and_scan_round_trips() -> None:
    async def raises() -> CheckResult:
        raise RuntimeError("192.0.2.12")

    report = asyncio.run(
        run_scan([StubCheck("raises", raises), StubCheck("good", succeeds)])
    )
    assert [(item.name, item.status) for item in report.checks] == [
        ("raises", "fail"),
        ("good", "ok"),
    ]
    assert report.checks[0].error == "Check could not complete (RuntimeError)."
    assert "192.0.2.12" not in report.model_dump_json()
    assert ScanReport.model_validate_json(report.model_dump_json()) == report


def test_check_timeout_cancels_hanging_check() -> None:
    cancelled = False

    async def hangs() -> CheckResult:
        nonlocal cancelled
        try:
            await asyncio.Event().wait()
        finally:
            cancelled = True
        return CheckResult(status="ok")

    report = asyncio.run(
        run_scan(
            [StubCheck("hangs", hangs, 0.03), StubCheck("good", succeeds)], budget=1
        )
    )
    assert [(item.status, item.error) for item in report.checks] == [
        ("fail", "Check timed out."),
        ("ok", None),
    ]
    assert cancelled


def test_global_budget_cancels_active_and_queued_checks() -> None:
    started: list[str] = []
    progress: list[CheckEntry] = []

    async def hangs() -> CheckResult:
        started.append("active")
        await asyncio.Event().wait()
        return CheckResult(status="ok")

    async def queued() -> CheckResult:
        started.append("queued")
        return CheckResult(status="ok")

    report = asyncio.run(
        run_scan(
            [StubCheck("active", hangs), StubCheck("queued", queued)],
            budget=0.05,
            concurrency=1,
            on_result=progress.append,
        )
    )
    assert started == ["active"]
    assert progress == report.checks
    assert all(item.status == "fail" for item in report.checks)
    assert all(item.error == "Scan budget exhausted." for item in report.checks)


def test_checks_can_run_concurrently() -> None:
    async def exercise() -> ScanReport:
        both_started = asyncio.Event()
        started = 0

        async def check() -> CheckResult:
            nonlocal started
            started += 1
            if started == 2:
                both_started.set()
            await both_started.wait()
            return CheckResult(status="ok")

        return await run_scan(
            [StubCheck("one", check), StubCheck("two", check)], concurrency=2
        )

    assert [item.status for item in asyncio.run(exercise()).checks] == ["ok", "ok"]


def test_exclusive_checks_run_first_and_never_overlap_other_checks() -> None:
    running: set[str] = set()
    overlaps: dict[str, set[str]] = {}
    order: list[str] = []

    def tracked(name: str, *, exclusive: bool = False) -> StubCheck:
        async def action() -> CheckResult:
            order.append(name)
            running.add(name)
            for other in running:
                overlaps.setdefault(other, set()).update(running - {other})
            await asyncio.sleep(0.01)
            running.remove(name)
            return CheckResult(status="ok")

        check = StubCheck(name, action)
        check.exclusive = exclusive
        return check

    report = asyncio.run(
        run_scan(
            [
                tracked("one"),
                tracked("quiet-a", exclusive=True),
                tracked("two"),
                tracked("quiet-b", exclusive=True),
            ]
        )
    )
    assert order == ["quiet-a", "quiet-b", "one", "two"]
    assert overlaps == {
        "quiet-a": set(),
        "quiet-b": set(),
        "one": {"two"},
        "two": {"one"},
    }
    assert [item.name for item in report.checks] == ["one", "quiet-a", "two", "quiet-b"]


def test_a_failing_exclusive_check_still_releases_the_others() -> None:
    async def hangs() -> CheckResult:
        await asyncio.Event().wait()
        return CheckResult(status="ok")

    quiet = StubCheck("quiet", hangs, 0.02)
    quiet.exclusive = True
    report = asyncio.run(run_scan([quiet, StubCheck("good", succeeds)], budget=1))
    assert [(item.status, item.error) for item in report.checks] == [
        ("fail", "Check timed out."),
        ("ok", None),
    ]
