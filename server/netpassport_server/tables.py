from datetime import datetime
from uuid import UUID

from pydantic import JsonValue
from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Network(Base):
    __tablename__ = "networks"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    network_key: Mapped[str] = mapped_column(String(64), unique=True)
    label: Mapped[str | None] = mapped_column(String(80))
    asn: Mapped[int | None] = mapped_column(BigInteger)


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint("score BETWEEN 0 AND 100", name="ck_scan_score"),
        Index(
            "ix_scans_outbox", "received_at", postgresql_where=text("queued_at IS NULL")
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    network_id: Mapped[UUID] = mapped_column(ForeignKey("networks.id"), index=True)
    slug: Mapped[str] = mapped_column(String(32), unique=True)
    payload: Mapped[dict[str, JsonValue]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[int]
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    queued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    failed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    score: Mapped[int | None]


class CheckRow(Base):
    __tablename__ = "checks"

    scan_id: Mapped[UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    name: Mapped[str] = mapped_column(String(40), primary_key=True)
    module: Mapped[str] = mapped_column(String(2))
    status: Mapped[str] = mapped_column(String(4))
    value: Mapped[dict[str, JsonValue]] = mapped_column(JSONB)


class VerdictRow(Base):
    __tablename__ = "verdicts"

    scan_id: Mapped[UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    app: Mapped[str] = mapped_column(String(20), primary_key=True)
    label: Mapped[str] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(7))
    reason: Mapped[str] = mapped_column(String(200))


class NetworkStat(Base):
    __tablename__ = "network_stats"
    __table_args__ = (Index("ix_network_stats_app", "app"),)

    network_id: Mapped[UUID] = mapped_column(
        ForeignKey("networks.id", ondelete="CASCADE"), primary_key=True
    )
    app: Mapped[str] = mapped_column(String(20), primary_key=True)
    ok_count: Mapped[int]
    risky_count: Mapped[int]
    blocked_count: Mapped[int]
