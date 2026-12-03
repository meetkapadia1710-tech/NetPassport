from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session

from netpassport.models import AppId, AppVerdict, CheckEntry, VerdictStatus
from netpassport.upload_schema import MAX_ASN, Asn
from netpassport_server.tables import CheckRow, Network, NetworkStat, Scan, VerdictRow


class NetworkInfo(BaseModel):
    id: UUID
    label: str | None
    asn: Asn


class Report(BaseModel):
    slug: str
    scan_id: UUID
    status: Literal["pending", "ready", "failed"]
    network: NetworkInfo
    created_at: datetime
    duration_ms: int
    score: int | None
    checks: list[CheckEntry]
    verdicts: list[AppVerdict]


class AppStats(BaseModel):
    app: AppId
    status: VerdictStatus
    ok: int
    risky: int
    blocked: int
    scans: int


class NetworkResult(NetworkInfo):
    scans: int


class NetworkSummary(NetworkResult):
    apps: list[AppStats]


class AppNetwork(BaseModel):
    network: NetworkInfo
    stats: AppStats


def network_info(network: Network) -> NetworkInfo:
    return NetworkInfo(id=network.id, label=network.label, asn=network.asn or "unknown")


def app_stats(row: NetworkStat) -> AppStats:
    counts = {
        "ok": row.ok_count,
        "risky": row.risky_count,
        "blocked": row.blocked_count,
    }
    dominant = max(("blocked", "risky", "ok"), key=counts.__getitem__)
    return AppStats.model_validate(
        {
            "app": row.app,
            "status": dominant,
            "scans": sum(counts.values()),
            **counts,
        }
    )


def read_report(session: Session, slug: str) -> Report | None:
    row = session.execute(
        select(Scan, Network).join(Network).where(Scan.slug == slug)
    ).one_or_none()
    if row is None:
        return None
    scan, network = row
    checks: list[CheckEntry] = []
    verdicts: list[AppVerdict] = []
    status: Literal["pending", "ready", "failed"] = "pending"
    if scan.processed_at is not None:
        status = "ready"
        check_rows = session.scalars(
            select(CheckRow)
            .where(CheckRow.scan_id == scan.id)
            .order_by(CheckRow.module, CheckRow.name)
        )
        checks = [
            CheckEntry.model_validate(
                {
                    "name": entry.name,
                    "module": entry.module,
                    "status": entry.status,
                    "value": entry.value,
                }
            )
            for entry in check_rows
        ]
        verdict_rows = session.scalars(
            select(VerdictRow)
            .where(VerdictRow.scan_id == scan.id)
            .order_by(VerdictRow.app)
        )
        verdicts = [
            AppVerdict.model_validate(
                {
                    "app": entry.app,
                    "label": entry.label,
                    "status": entry.status,
                    "reason": entry.reason,
                }
            )
            for entry in verdict_rows
        ]
    elif scan.failed_at is not None:
        status = "failed"
    return Report(
        slug=scan.slug,
        scan_id=scan.id,
        status=status,
        network=network_info(network),
        created_at=scan.created_at,
        duration_ms=scan.duration_ms,
        score=scan.score,
        checks=checks,
        verdicts=verdicts,
    )


def filter_networks[T: tuple[object, ...]](
    statement: Select[T], query: str
) -> Select[T]:
    term = query.strip()
    if not term:
        return statement
    label = Network.label.icontains(term, autoescape=True)
    digits = term.upper().removeprefix("AS")
    if digits.isascii() and digits.isdecimal() and len(digits) <= 10:
        asn = int(digits)
        if 1 <= asn <= MAX_ASN:
            return statement.where(or_(label, Network.asn == asn))
    return statement.where(label)


def search_networks(session: Session, query: str, limit: int) -> list[NetworkResult]:
    scans = (
        select(Scan.network_id, func.count(Scan.id).label("total"))
        .where(Scan.processed_at.is_not(None))
        .group_by(Scan.network_id)
        .subquery()
    )
    total = func.coalesce(scans.c.total, 0)
    statement = select(Network, total).outerjoin(
        scans, Network.id == scans.c.network_id
    )
    rows = session.execute(
        filter_networks(statement, query)
        .order_by(total.desc(), Network.label, Network.id)
        .limit(limit)
    )
    return [
        NetworkResult(**network_info(network).model_dump(), scans=count)
        for network, count in rows
    ]


def network_summary(session: Session, network_id: UUID) -> NetworkSummary | None:
    network = session.get(Network, network_id)
    if network is None:
        return None
    rows = session.scalars(
        select(NetworkStat)
        .where(NetworkStat.network_id == network_id)
        .order_by(NetworkStat.app)
    )
    stats = [app_stats(row) for row in rows]
    total = stats[0].scans if stats else 0
    return NetworkSummary(**network_info(network).model_dump(), scans=total, apps=stats)


def app_networks(
    session: Session, app: AppId, query: str, limit: int
) -> list[AppNetwork]:
    statement = (
        select(Network, NetworkStat).join(NetworkStat).where(NetworkStat.app == app)
    )
    total = NetworkStat.ok_count + NetworkStat.risky_count + NetworkStat.blocked_count
    rows = session.execute(
        filter_networks(statement, query)
        .order_by((NetworkStat.ok_count / total).desc(), total.desc(), Network.id)
        .limit(limit)
    )
    return [
        AppNetwork(network=network_info(network), stats=app_stats(stats))
        for network, stats in rows
    ]
