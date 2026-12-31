from threading import Event
from unittest.mock import Mock
from uuid import uuid4

import pytest
from redis.exceptions import ConnectionError
from sqlalchemy.exc import SQLAlchemyError

from netpassport_server import worker
from netpassport_server.queue import Job, ScanQueue
from netpassport_server.settings import Settings

pytestmark = pytest.mark.unit


def test_database_error_retries_then_dead_letters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    queue = Mock(spec=ScanQueue)
    queue.settings = Settings.load({"NETPASSPORT_MAX_ATTEMPTS": "2"})
    factory = Mock()
    scan_id = uuid4()
    processing = Mock(side_effect=SQLAlchemyError("test failure"))
    mark_failed = Mock(return_value=True)
    monkeypatch.setattr(worker, "process_scan", processing)
    monkeypatch.setattr(worker, "mark_failed", mark_failed)
    initial = Job("1-0", {"scan_id": str(scan_id)}, 1)
    final = Job(initial.message_id, initial.fields, 2)

    worker.work_job(factory, queue, initial)
    queue.reject.assert_not_called()
    queue.acknowledge.assert_not_called()
    mark_failed.assert_not_called()

    worker.work_job(factory, queue, final)
    mark_failed.assert_called_once_with(factory, scan_id)
    queue.reject.assert_called_once_with(final, scan_id, "database_error")
    queue.acknowledge.assert_not_called()
    assert processing.call_count == 2


def test_worker_reconnects_and_recreates_consumer_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stop = Mock(spec=Event)
    stop.is_set.side_effect = [False, False, True]
    queue = Mock(spec=ScanQueue)
    queue.read.side_effect = [ConnectionError("test disconnect"), []]
    publisher = Mock()
    monkeypatch.setattr(worker, "publish_pending", publisher)
    factory = Mock()

    worker.run_worker(factory, queue, stop)

    assert queue.ensure_group.call_count == 2
    assert queue.read.call_count == 2
    stop.wait.assert_called_once_with(0.5)


def test_failing_outbox_does_not_block_queued_jobs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stop = Mock(spec=Event)
    stop.is_set.side_effect = [False, False, True]
    queue = Mock(spec=ScanQueue)
    queue.read.return_value = []
    publisher = Mock(side_effect=SQLAlchemyError("unreadable row"))
    monkeypatch.setattr(worker, "publish_pending", publisher)
    monkeypatch.setattr(worker, "monotonic", Mock(return_value=100.0))

    worker.run_worker(Mock(), queue, stop)

    publisher.assert_called_once()
    queue.read.assert_called_once()


def test_failing_recovery_does_not_block_new_or_queued_jobs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stop = Mock(spec=Event)
    stop.is_set.side_effect = [False, False, True]
    queue = Mock(spec=ScanQueue)
    queue.read.return_value = []
    recovery = Mock(side_effect=SQLAlchemyError("recovery failed"))
    publisher = Mock()
    monkeypatch.setattr(worker, "requeue_lost", recovery)
    monkeypatch.setattr(worker, "publish_pending", publisher)
    monkeypatch.setattr(worker, "monotonic", Mock(return_value=100.0))

    worker.run_worker(Mock(), queue, stop)

    recovery.assert_called_once()
    publisher.assert_called_once()
    queue.read.assert_called_once()
