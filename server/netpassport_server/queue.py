import hmac
from dataclasses import dataclass
from typing import TypedDict, cast
from uuid import UUID

from redis import Redis
from redis.exceptions import ResponseError

from netpassport_server.settings import Settings

RATE_SCRIPT = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return n
"""
DEAD_LETTER_SCRIPT = """
if redis.call('XACK', KEYS[1], ARGV[1], ARGV[2]) == 1 then
    redis.call('XADD', KEYS[2], '*', 'message_id', ARGV[2], 'scan_id', ARGV[3],
        'reason', ARGV[4], 'attempts', ARGV[5])
    redis.call('XDEL', KEYS[1], ARGV[2])
end
"""


class Pending(TypedDict):
    message_id: str
    time_since_delivered: int
    times_delivered: int


StreamEntry = tuple[str, dict[str, str]]


@dataclass(frozen=True)
class Job:
    message_id: str
    fields: dict[str, str]
    attempts: int


class ScanQueue:
    def __init__(self, redis: Redis, settings: Settings) -> None:
        self.redis = redis
        self.settings = settings
        self.stream = f"{settings.prefix}:scan-jobs"
        self.dead_letter = f"{settings.prefix}:dead-letter"
        self.group = "scan-workers"

    def ensure_group(self) -> None:
        try:
            self.redis.xgroup_create(self.stream, self.group, id="0", mkstream=True)
        except ResponseError as error:
            if not str(error).startswith("BUSYGROUP"):
                raise

    def publish(self, scan_id: UUID) -> None:
        self.redis.xadd(self.stream, {"scan_id": str(scan_id)})

    def has_jobs(self) -> bool:
        """Jobs stay in the stream until handled, including ones being worked on."""
        return self.redis.xlen(self.stream) != 0

    def read(self, consumer: str) -> list[Job]:
        pending = cast(
            list[Pending],
            self.redis.xpending_range(
                self.stream,
                self.group,
                "-",
                "+",
                100,
                idle=self.settings.reclaim_ms,
            ),
        )
        reclaimed: list[Job] = []
        for item in pending:
            attempts = item["times_delivered"]
            idle = self.settings.reclaim_ms * 2 ** min(max(attempts - 1, 0), 6)
            if item["time_since_delivered"] < idle:
                continue
            entries = cast(
                list[StreamEntry],
                self.redis.xclaim(
                    self.stream,
                    self.group,
                    consumer,
                    idle,
                    [item["message_id"]],
                ),
            )
            reclaimed.extend(
                Job(message_id, fields, attempts + 1) for message_id, fields in entries
            )
            if len(reclaimed) >= 10:
                break
        if reclaimed:
            return reclaimed
        groups = cast(
            list[tuple[str, list[StreamEntry]]] | None,
            self.redis.xreadgroup(
                self.group,
                consumer,
                {self.stream: ">"},
                count=10,
                block=500,
            ),
        )
        return [
            Job(message_id, fields, 1)
            for _, entries in (groups or [])
            for message_id, fields in entries
        ]

    def acknowledge(self, job: Job) -> None:
        with self.redis.pipeline() as pipeline:
            pipeline.xack(self.stream, self.group, job.message_id)
            pipeline.xdel(self.stream, job.message_id)
            pipeline.execute()

    def reject(self, job: Job, scan_id: UUID | None, reason: str) -> None:
        self.redis.eval(
            DEAD_LETTER_SCRIPT,
            2,
            self.stream,
            self.dead_letter,
            self.group,
            job.message_id,
            str(scan_id) if scan_id else "",
            reason,
            job.attempts,
        )

    def allow_upload(self, peer: str) -> bool:
        digest = hmac.digest(self.settings.rate_secret, peer.encode(), "sha256").hex()
        key = f"{self.settings.prefix}:rate:{digest}"
        count = cast(
            int, self.redis.eval(RATE_SCRIPT, 1, key, self.settings.rate_window_seconds)
        )
        return count <= self.settings.rate_limit


def redis_connection(url: str) -> Redis:
    return Redis.from_url(
        url,
        decode_responses=True,
        protocol=2,
        socket_connect_timeout=3,
        socket_timeout=3,
    )
