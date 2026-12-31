import os
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker


def positive(env: Mapping[str, str], key: str, default: int) -> int:
    value = int(env.get(key, str(default)))
    if value < 1:
        raise ValueError(f"{key} must be positive")
    return value


def cors_origins(value: str) -> tuple[str, ...]:
    origins = tuple(origin.strip() for origin in value.split(",") if origin.strip())
    for origin in origins:
        parts = urlsplit(origin)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or origin != f"{parts.scheme}://{parts.netloc}"
            or any(char.isspace() for char in origin)
            or "*" in origin
        ):
            raise ValueError("CORS requires explicit HTTP origins without paths")
        _ = parts.port
    return origins


def certificate_fingerprint(value: str) -> str | None:
    fingerprint = value.strip().replace(":", "").lower()
    if not fingerprint:
        return None
    if re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None:
        raise ValueError("NETPASSPORT_PROBE_FINGERPRINT must be a SHA-256 fingerprint")
    return fingerprint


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
    cors_origins: tuple[str, ...] = ()
    probe_fingerprint: str | None = None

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
            cors_origins=cors_origins(env.get("NETPASSPORT_CORS_ORIGINS", "")),
            probe_fingerprint=certificate_fingerprint(
                env.get("NETPASSPORT_PROBE_FINGERPRINT", "")
            ),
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
