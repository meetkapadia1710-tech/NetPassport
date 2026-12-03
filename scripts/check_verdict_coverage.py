import dis
import sys
from collections.abc import Callable
from pathlib import Path
from types import CodeType, FrameType

import pytest

MINIMUM_COVERAGE = 90
ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "client" / "netpassport" / "verdict.py"
type TraceFunction = Callable[[FrameType, str, object], TraceFunction | None]


def executable_lines(code: CodeType) -> set[int]:
    lines = {
        position.lineno
        for instruction in dis.get_instructions(code)
        if instruction.opname not in {"RESUME", "COPY_FREE_VARS", "MAKE_CELL"}
        and (position := instruction.positions) is not None
        and position.lineno is not None
        and position.lineno > 0
    }
    for constant in code.co_consts:
        if isinstance(constant, CodeType):
            lines.update(executable_lines(constant))
    return lines


def main() -> int:
    executed: set[int] = set()
    filename = str(TARGET)

    def trace(frame: FrameType, event: str, arg: object) -> TraceFunction | None:
        if frame.f_code.co_filename != filename:
            return None
        if event == "line":
            executed.add(frame.f_lineno)
        return trace

    previous = sys.gettrace()
    sys.settrace(trace)
    try:
        result = pytest.main(
            ["-q", "-m", "unit", str(ROOT / "client/tests/phase5/test_verdict.py")]
        )
    finally:
        sys.settrace(previous)
    if result != pytest.ExitCode.OK:
        return int(result)
    measured = executable_lines(compile(TARGET.read_bytes(), filename, "exec"))
    count = len(executed & measured)
    percentage = 100 * count / len(measured)
    print(f"Verdict line coverage: {percentage:.2f}% ({count}/{len(measured)})")
    if percentage < MINIMUM_COVERAGE:
        print("Uncovered lines:", ", ".join(map(str, sorted(measured - executed))))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
