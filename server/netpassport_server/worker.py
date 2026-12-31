import logging
import signal
from pathlib import Path
from threading import Event
from time import monotonic
from types import FrameType
from uuid import UUID, uuid4

from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from netpassport_server.events import log_event
from netpassport_server.queue import Job, ScanQueue, redis_connection
from netpassport_server.settings import Settings, database, sessions
from netpassport_server.store import (
    PoisonJob,
    mark_failed,
    process_scan,
    publish_pending,
    requeue_lost,
)
from netpassport_server.worker_health import heartbeat_path


def work_job(factory: sessionmaker[Session], queue: ScanQueue, job: Job) -> None:
    scan_id: UUID | None = None
    try:
        scan_id = UUID(job.fields.get("scan_id", ""))
    except ValueError:
        reason = "invalid_scan_id"
    else:
        try:
            process_scan(factory, scan_id)
        except PoisonJob as error:
            reason = str(error)
        except SQLAlchemyError:
            reason = "database_error"
        else:
            queue.acknowledge(job)
            return
    if job.attempts < queue.settings.max_attempts:
        log_event(
            logging.WARNING, "scan_job_deferred", reason=reason, attempt=job.attempts
        )
    elif scan_id is None or mark_failed(factory, scan_id):
        queue.reject(job, scan_id, reason)
    else:
        queue.acknowledge(job)


def run_worker(
    factory: sessionmaker[Session],
    queue: ScanQueue,
    stop: Event,
    heartbeat: Path | None = None,
) -> None:
    consumer = uuid4().hex
    next_outbox = 0.0
    next_recovery = 0.0
    needs_group = True
    while not stop.is_set():
        try:
            if needs_group:
                queue.ensure_group()
                needs_group = False
            # Both passes schedule their next run first, so one that fails cannot
            # keep the worker from reading jobs that are already queued.
            if monotonic() >= next_recovery:
                next_recovery = monotonic() + 30
                requeue_lost(factory, queue)
            if monotonic() >= next_outbox:
                next_outbox = monotonic() + 1
                publish_pending(factory, queue)
            for job in queue.read(consumer):
                if stop.is_set():
                    break
                work_job(factory, queue, job)
            if heartbeat is not None:
                heartbeat.touch()
        except (SQLAlchemyError, RedisError) as error:
            log_event(logging.WARNING, "worker_retry", error_type=type(error).__name__)
            needs_group = True
            stop.wait(0.5)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    settings = Settings.load()
    engine = database(settings.database_url)
    redis = redis_connection(settings.redis_url)
    stop = Event()
    heartbeat = heartbeat_path()

    def stop_worker(signum: int, frame: FrameType | None) -> None:
        stop.set()

    signal.signal(signal.SIGINT, stop_worker)
    signal.signal(signal.SIGTERM, stop_worker)
    try:
        if heartbeat is not None:
            heartbeat.unlink(missing_ok=True)
        run_worker(sessions(engine), ScanQueue(redis, settings), stop, heartbeat)
    finally:
        if heartbeat is not None:
            heartbeat.unlink(missing_ok=True)
        redis.close()
        engine.dispose()


if __name__ == "__main__":
    main()
