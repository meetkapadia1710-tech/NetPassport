import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker


def positive(env: Mapping[str, str], key: str, default: int) -> int:
    value = int(env.get(key, str(default)))
    if value < 1:
        raise ValueError(f"{key} must be positive")
    return value


@dataclass(frozen=True)
class Settings:
    database_url: str
    redis_url: str
    probe_url: str
    prefix: str
    rate_secret: bytes
    rate_limit: int
    rate_window_seconds: int
    reclaim_ms: int
    max_attempts: int

    @classmethod
    def load(cls, env: Mapping[str, str] = os.environ) -> "Settings":
        return cls(
            database_url=env.get(
                "NETPASSPORT_DATABASE_URL",
                "postgresql+psycopg://netpassport:netpassport_local@127.0.0.1:15432/netpassport",
            ),
            redis_url=env.get("NETPASSPORT_REDIS_URL", "redis://127.0.0.1:16379/0"),
            probe_url=env.get("NETPASSPORT_PROBE_URL", "http://127.0.0.1:18000"),
            prefix=env.get("NETPASSPORT_QUEUE_PREFIX", "netpassport"),
            rate_secret=(
                env.get("NETPASSPORT_RATE_SECRET") or secrets.token_hex(32)
            ).encode(),
            rate_limit=positive(env, "NETPASSPORT_RATE_LIMIT", 120),
            rate_window_seconds=positive(env, "NETPASSPORT_RATE_WINDOW", 60),
            reclaim_ms=positive(env, "NETPASSPORT_RECLAIM_MS", 2000),
            max_attempts=positive(env, "NETPASSPORT_MAX_ATTEMPTS", 3),
        )


def database(url: str) -> Engine:
    return create_engine(
        url,
        pool_pre_ping=True,
        hide_parameters=True,
        connect_args={"connect_timeout": 4},
    )


def sessions(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(engine, expire_on_commit=False)
