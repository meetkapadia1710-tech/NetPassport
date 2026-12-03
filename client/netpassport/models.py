from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, JsonValue

Status = Literal["ok", "warn", "fail", "skip"]
Module = Literal["M1", "M2", "M3", "M4", "M5"]


class CheckResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Status
    value: dict[str, JsonValue] = Field(default_factory=dict)
    error: str | None = None


class CheckEntry(CheckResult):
    name: str
    module: Module


def utc_now() -> datetime:
    return datetime.now(UTC)


class ScanReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: UUID = Field(default_factory=uuid4)
    created_at: datetime = Field(default_factory=utc_now)
    duration_ms: int = Field(ge=0)
    checks: list[CheckEntry]
