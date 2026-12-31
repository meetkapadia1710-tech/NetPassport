import asyncio
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence

from netpassport.models import CheckEntry, CheckResult, Module, ScanReport, utc_now

SCAN_BUDGET = 60.0
OnResult = Callable[[CheckEntry], None]


class Check(ABC):
    name: str
    module: Module
    timeout: float
    # Runs before the other checks so their traffic cannot distort it.
    exclusive: bool = False

    @abstractmethod
    async def run(self) -> CheckResult:
        """Perform a bounded measurement."""


def entry(check: Check, result: CheckResult) -> CheckEntry:
    return CheckEntry(
        name=check.name,
        module=check.module,
        status=result.status,
        value=result.value,
        error=result.error,
    )


async def run_scan(
    checks: Sequence[Check],
    *,
    budget: float = SCAN_BUDGET,
    concurrency: int = 4,
    on_result: OnResult | None = None,
) -> ScanReport:
    if not 0 <= budget <= SCAN_BUDGET or concurrency < 1:
        raise ValueError("Invalid scan budget or concurrency")

    loop = asyncio.get_running_loop()
    started = loop.time()
    created_at = utc_now()
    slots = asyncio.Semaphore(concurrency)
    if not checks:
        return ScanReport(created_at=created_at, duration_ms=0, checks=[])

    waiting = sum(check.exclusive for check in checks)
    alone = asyncio.Lock()
    quiet_done = asyncio.Event()
    if not waiting:
        quiet_done.set()

    async def measure(check: Check) -> CheckResult:
        try:
            async with asyncio.timeout(check.timeout):
                return await check.run()
        except TimeoutError:
            return CheckResult(status="fail", error="Check timed out.")
        except Exception as error:
            return CheckResult(
                status="fail",
                error=f"Check could not complete ({type(error).__name__}).",
            )

    async def execute(check: Check) -> CheckEntry:
        nonlocal waiting
        if check.exclusive:
            async with alone:
                result = await measure(check)
            waiting -= 1
            if not waiting:
                quiet_done.set()
        else:
            await quiet_done.wait()
            async with slots:
                result = await measure(check)
        completed = entry(check, result)
        if on_result is not None:
            on_result(completed)
        return completed

    tasks = [asyncio.create_task(execute(check)) for check in checks] if budget else []
    try:
        done, _ = await asyncio.wait(tasks, timeout=budget) if tasks else (set(), set())
        results = []
        for index, check in enumerate(checks):
            if tasks and tasks[index] in done:
                results.append(tasks[index].result())
            else:
                result = entry(
                    check, CheckResult(status="fail", error="Scan budget exhausted.")
                )
                results.append(result)
                if on_result is not None:
                    on_result(result)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    duration_ms = round((loop.time() - started) * 1000)
    return ScanReport(created_at=created_at, duration_ms=duration_ms, checks=results)
