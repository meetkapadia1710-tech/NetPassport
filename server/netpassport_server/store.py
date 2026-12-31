import hmac
from datetime import timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

from pydantic import ValidationError
from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, defer, sessionmaker

from netpassport.models import CheckEntry, utc_now
from netpassport.upload_schema import ScanUpload, delete_key
from netpassport.verdict import assess, load_rules
from netpassport_server.queue import ScanQueue
from netpassport_server.tables import CheckRow, Network, NetworkStat, Scan, VerdictRow

# The worker never needs the uploaded date, and a stored date that Python cannot
# represent would otherwise make the whole row unreadable.
WITHOUT_SCAN_DATE = defer(Scan.created_at, raiseload=True)
# Long enough that a scan being published right now is never mistaken for lost.
LOST_AFTER = timedelta(seconds=60)
STAT_COUNTS = {
    "ok": NetworkStat.ok_count,
    "risky": NetworkStat.risky_count,
    "blocked": NetworkStat.blocked_count,
}


class ScanConflict(Exception):
    pass


class PoisonJob(Exception):
    pass


def name_network(session: Session, network_id: UUID) -> None:
    """Name a network by the label most of its scans use. Ties go to the oldest."""
    label = Scan.payload["label"].astext.label("used_label")
    most_used = (
        select(label)
        .where(Scan.network_id == network_id, Scan.payload["label"].astext.is_not(None))
        .group_by("used_label")
        .order_by(func.count().desc(), func.min(Scan.received_at))
        .limit(1)
    )
    session.execute(
        update(Network)
        .where(Network.id == network_id)
        .values(label=most_used.scalar_subquery())
    )


def create_scan(factory: sessionmaker[Session], upload: ScanUpload) -> str:
    body = upload.model_dump(mode="json")
    with factory.begin() as session:
        existing = session.get(Scan, upload.scan_id)
        if existing is not None:
            # Scans stored before delete keys existed have no such field.
            if {"delete_key": None, **existing.payload} != body:
                raise ScanConflict
            return existing.slug
        asn = upload.asn if isinstance(upload.asn, int) else None
        network_insert = insert(Network).values(
            id=uuid4(),
            network_key=upload.network_key,
            label=upload.label,
            asn=asn,
        )
        # Updating the existing row also locks it, so labels are counted one upload
        # at a time and the network cannot be deleted before this scan joins it.
        network_id, network_label = session.execute(
            network_insert.on_conflict_do_update(
                index_elements=[Network.network_key],
                set_={"asn": func.coalesce(Network.asn, network_insert.excluded.asn)},
            ).returning(Network.id, Network.label)
        ).one()
        slug = token_urlsafe(12)
        statement = insert(Scan).values(
            id=upload.scan_id,
            network_id=network_id,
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
            # Another vote for the current name, or no vote, cannot change it.
            if upload.label is not None and upload.label != network_label:
                name_network(session, network_id)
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


def requeue_lost(factory: sessionmaker[Session], queue: ScanQueue) -> None:
    """Return scans to the outbox when Redis no longer holds their jobs."""
    if queue.has_jobs():
        return
    with factory.begin() as session:
        session.execute(
            update(Scan)
            .where(
                Scan.queued_at < utc_now() - LOST_AFTER,
                Scan.processed_at.is_(None),
                Scan.failed_at.is_(None),
            )
            .values(queued_at=None)
        )


def process_scan(factory: sessionmaker[Session], scan_id: UUID) -> None:
    with factory.begin() as session:
        scan = session.scalar(
            select(Scan)
            .where(Scan.id == scan_id)
            .options(WITHOUT_SCAN_DATE)
            .with_for_update()
        )
        # A missing scan was deleted by its uploader while the job was queued.
        if (
            scan is None
            or scan.processed_at is not None
            or scan.failed_at is not None
        ):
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


def delete_scan(factory: sessionmaker[Session], scan_id: UUID, token: str) -> bool:
    """Delete a scan and its share of the crowd counts if the token matches."""
    with factory.begin() as session:
        scan = session.scalar(
            select(Scan)
            .where(Scan.id == scan_id)
            .options(WITHOUT_SCAN_DATE)
            .with_for_update()
        )
        if scan is None:
            return False
        expected = scan.payload.get("delete_key")
        if not isinstance(expected, str) or not hmac.compare_digest(
            expected, delete_key(token)
        ):
            return False
        network_id = scan.network_id
        # Blocks uploads to this network until its name and counts are settled.
        session.execute(
            select(Network.id).where(Network.id == network_id).with_for_update()
        )
        verdicts = session.execute(
            select(VerdictRow.app, VerdictRow.status)
            .where(VerdictRow.scan_id == scan_id)
            .order_by(VerdictRow.app)
        ).all()
        for app, status in verdicts:
            count = STAT_COUNTS[status]
            session.execute(
                update(NetworkStat)
                .where(NetworkStat.network_id == network_id, NetworkStat.app == app)
                .values({count: count - 1})
            )
        # The app ranking divides by the total, so no row may stay at zero.
        session.execute(
            delete(NetworkStat).where(
                NetworkStat.network_id == network_id,
                NetworkStat.ok_count
                + NetworkStat.risky_count
                + NetworkStat.blocked_count
                == 0,
            )
        )
        session.execute(delete(Scan).where(Scan.id == scan_id))
        remaining = session.scalar(
            select(Scan.id).where(Scan.network_id == network_id).limit(1)
        )
        if remaining is None:
            session.execute(delete(Network).where(Network.id == network_id))
        else:
            name_network(session, network_id)
        return True
