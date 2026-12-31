import os
import secrets
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from uuid import UUID

from netpassport.models import ScanReport

HistoryStatus = Literal[
    "local", "declined", "queued", "uploaded", "rejected", "deleted"
]
SCHEMA = """
CREATE TABLE IF NOT EXISTS installation (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    salt TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS history (
    scan_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    score INTEGER,
    status TEXT NOT NULL,
    api_url TEXT,
    payload TEXT,
    report_url TEXT,
    error TEXT
);
"""


@dataclass(frozen=True)
class PendingUpload:
    scan_id: UUID
    api_url: str
    payload: str


@dataclass(frozen=True)
class HistoryItem:
    scan_id: str
    created_at: str
    score: int | None
    status: HistoryStatus
    report_url: str | None


def state_path(env: Mapping[str, str] = os.environ) -> Path:
    if configured := env.get("NETPASSPORT_STATE_DIR"):
        return Path(configured).expanduser() / "history.sqlite3"
    if os.name == "nt":
        base = Path(env.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
        return base / "NetPassport" / "history.sqlite3"
    base = Path(env.get("XDG_STATE_HOME", str(Path.home() / ".local" / "state")))
    return base / "netpassport" / "history.sqlite3"


class HistoryStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.path, timeout=5.0)) as conn, conn:
            yield conn

    def salt(self) -> bytes:
        with self.connection() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO installation VALUES (1, ?)",
                (secrets.token_hex(32),),
            )
            row = conn.execute("SELECT salt FROM installation WHERE id = 1").fetchone()
        assert row is not None
        return bytes.fromhex(row[0])

    def record(self, report: ScanReport) -> None:
        score = report.assessment.score if report.assessment is not None else None
        with self.connection() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO history (scan_id, created_at, score, status) "
                "VALUES (?, ?, ?, 'local')",
                (str(report.scan_id), report.created_at.isoformat(), score),
            )

    def decline(self, scan_id: UUID) -> None:
        with self.connection() as conn:
            conn.execute(
                "UPDATE history SET status = 'declined' "
                "WHERE scan_id = ? AND status = 'local'",
                (str(scan_id),),
            )

    def enqueue(self, upload: PendingUpload) -> None:
        with self.connection() as conn:
            updated = conn.execute(
                "UPDATE history SET status = 'queued', api_url = ?, payload = ? "
                "WHERE scan_id = ? AND status = 'local'",
                (upload.api_url, upload.payload, str(upload.scan_id)),
            )
            if updated.rowcount != 1:
                raise ValueError("Scan is already in history or was not recorded")

    def pending(self, api_url: str) -> list[PendingUpload]:
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT scan_id, api_url, payload FROM history WHERE status = 'queued' "
                "AND api_url = ? ORDER BY created_at, scan_id",
                (api_url,),
            )
            return [
                PendingUpload(UUID(scan_id), origin, payload)
                for scan_id, origin, payload in rows
            ]

    def finish(
        self,
        scan_id: UUID,
        status: Literal["queued", "uploaded", "rejected"],
        report_url: str | None,
        error: str | None,
    ) -> None:
        with self.connection() as conn:
            conn.execute(
                "UPDATE history SET status = ?, report_url = ?, error = ?, "
                "payload = CASE WHEN ? = 'queued' THEN payload ELSE NULL END "
                "WHERE scan_id = ? AND status = 'queued'",
                (status, report_url, error, status, str(scan_id)),
            )

    def uploaded_to(self, scan_id: UUID) -> str | None:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT api_url FROM history WHERE scan_id = ? AND status = 'uploaded'",
                (str(scan_id),),
            ).fetchone()
        return str(row[0]) if row is not None else None

    def mark_deleted(self, scan_id: UUID) -> None:
        with self.connection() as conn:
            conn.execute(
                "UPDATE history SET status = 'deleted', report_url = NULL "
                "WHERE scan_id = ? AND status = 'uploaded'",
                (str(scan_id),),
            )

    def recent(self, limit: int) -> list[HistoryItem]:
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT scan_id, created_at, score, status, report_url "
                "FROM history ORDER BY created_at DESC, scan_id DESC LIMIT ?",
                (limit,),
            )
            return [HistoryItem(*row) for row in rows]
