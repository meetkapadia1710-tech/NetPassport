from secrets import token_urlsafe
from uuid import UUID, uuid4

from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, defer, sessionmaker

from netpassport.models import CheckEntry, utc_now
from netpassport.upload_schema import ScanUpload
from netpassport.verdict import assess, load_rules
from netpassport_server.queue import ScanQueue
from netpassport_server.tables import CheckRow, Network, NetworkStat, Scan, VerdictRow

# The worker never needs the uploaded date, and a stored date that Python cannot
# represent would otherwise make the whole row unreadable.
WITHOUT_SCAN_DATE = defer(Scan.created_at, raiseload=True)


class ScanConflict(Exception):
    pass


class PoisonJob(Exception):
    pass


def create_scan(factory: sessionmaker[Session], upload: ScanUpload) -> str:
    body = upload.model_dump(mode="json")
    with factory.begin() as session:
        existing = session.get(Scan, upload.scan_id)
        if existing is not None:
            if existing.payload != body:
                raise ScanConflict
            return existing.slug
        asn = upload.asn if isinstance(upload.asn, int) else None
        network_insert = insert(Network).values(
            id=uuid4(),
            network_key=upload.network_key,
            label=upload.label,
            asn=asn,
        )
        session.execute(
            network_insert.on_conflict_do_nothing(index_elements=[Network.network_key])
        )
        network = session.scalars(
            select(Network).where(Network.network_key == upload.network_key)
        ).one()
        if network.label is None and upload.label is not None:
            network.label = upload.label
        if network.asn is None and asn is not None:
            network.asn = asn
        slug = token_urlsafe(12)
        statement = insert(Scan).values(
            id=upload.scan_id,
            network_id=network.id,
            slug=slug,
            payload=body,
            received_at=utc_now(),
            created_at=upload.created_at,
            duration_ms=upload.duration_ms,
        )
        inserted = session.scalar(
            statement.on_conflict_do_nothing(index_elements=[Scan.id]).returning(
                Scan.slug
            )
        )
        if inserted is not None:
            return inserted
        existing = session.get_one(Scan, upload.scan_id)
        if existing.payload != body:
            raise ScanConflict
        return existing.slug


def publish_pending(
    factory: sessionmaker[Session], queue: ScanQueue, scan_id: UUID | None = None
) -> None:
    statement = select(Scan.id).where(
        Scan.queued_at.is_(None), Scan.processed_at.is_(None), Scan.failed_at.is_(None)
    )
    if scan_id is not None:
        statement = statement.where(Scan.id == scan_id)
    with factory.begin() as session:
        pending = session.scalars(
            statement.order_by(Scan.received_at)
            .limit(25)
            .with_for_update(skip_locked=True)
        ).all()
        for pending_id in pending:
            queue.publish(pending_id)
        if pending:
            session.execute(
                update(Scan).where(Scan.id.in_(pending)).values(queued_at=utc_now())
            )


def process_scan(factory: sessionmaker[Session], scan_id: UUID) -> None:
    with factory.begin() as session:
        scan = session.scalar(
            select(Scan)
            .where(Scan.id == scan_id)
            .options(WITHOUT_SCAN_DATE)
            .with_for_update()
        )
        if scan is None:
            raise PoisonJob("missing_scan")
        if scan.processed_at is not None or scan.failed_at is not None:
            return
        try:
            upload = ScanUpload.model_validate(scan.payload)
        except ValidationError:
            raise PoisonJob("invalid_payload") from None
        checks = [
            CheckEntry.model_validate(check.model_dump()) for check in upload.checks
        ]
        assessment = assess(checks, load_rules())
        for check in checks:
            session.add(
                CheckRow(
                    scan_id=scan.id,
                    name=check.name,
                    module=check.module,
                    status=check.status,
                    value=check.value,
                )
            )
        stats_rows = []
        for verdict in assessment.verdicts:
            session.add(
                VerdictRow(
                    scan_id=scan.id,
                    app=verdict.app,
                    label=verdict.label,
                    status=verdict.status,
                    reason=verdict.reason,
                )
            )
            stats_rows.append(
                {
                    "network_id": scan.network_id,
                    "app": verdict.app,
                    "ok_count": int(verdict.status == "ok"),
                    "risky_count": int(verdict.status == "risky"),
                    "blocked_count": int(verdict.status == "blocked"),
                }
            )
        stats = insert(NetworkStat).values(stats_rows)
        session.execute(
            stats.on_conflict_do_update(
                index_elements=[NetworkStat.network_id, NetworkStat.app],
                set_={
                    "ok_count": NetworkStat.ok_count + stats.excluded.ok_count,
                    "risky_count": NetworkStat.risky_count + stats.excluded.risky_count,
                    "blocked_count": NetworkStat.blocked_count
                    + stats.excluded.blocked_count,
                },
            )
        )
        scan.score = assessment.score
        scan.processed_at = utc_now()


def mark_failed(factory: sessionmaker[Session], scan_id: UUID) -> bool:
    with factory.begin() as session:
        scan = session.scalar(
            select(Scan)
            .where(Scan.id == scan_id)
            .options(WITHOUT_SCAN_DATE)
            .with_for_update()
        )
        if scan is None:
            return True
        if scan.processed_at is not None:
            return False
        scan.failed_at = scan.failed_at or utc_now()
        return True
