import subprocess

import pytest
from redis.exceptions import ResponseError
from sqlalchemy import text

from netpassport_server.queue import Job
from netpassport_server.settings import sessions
from netpassport_server.store import mark_failed
from tests.phase6.test_backend_integration import Backend, launch, sample, wait_for
from tests.phase6.test_backend_integration import backend as backend
from tests.phase6.test_backend_integration import (
    backend_environment as backend_environment,
)
from tests.phase6.test_backend_integration import rate_limit as rate_limit

pytestmark = pytest.mark.integration


def test_worker_process_drains_job_and_exits_cleanly(backend: Backend) -> None:
    # stdin EOF requests cooperative shutdown on Windows and Unix, allowing
    # the worker's normal SIGINT handler and atexit hooks to run.
    entry = """
import _thread
import sys
from threading import Thread
from netpassport_server.worker import main

def stop_on_eof():
    sys.stdin.buffer.read()
    _thread.interrupt_main()

Thread(target=stop_on_eof, daemon=True).start()
main()
"""
    slug = backend.submit(sample())
    with launch(["-c", entry], backend.env, stdin=subprocess.PIPE) as (process, log):
        wait_for(lambda: backend.ready(slug), "report from subprocess worker")
        assert process.stdin is not None
        process.stdin.close()
        assert process.wait(timeout=10) == 0, log.read().decode(errors="replace")
    assert backend.counts()["verdicts"] == 5


def test_consumer_group_reports_unexpected_redis_errors(backend: Backend) -> None:
    backend.queue.redis.set(backend.queue.stream, "wrong data type")
    with pytest.raises(ResponseError, match="WRONGTYPE"):
        backend.queue.ensure_group()


@pytest.mark.parametrize("rate_limit", [2], indirect=True)
def test_rate_limit_uses_independent_expiring_redis_buckets(backend: Backend) -> None:
    queue = backend.queue
    assert queue.allow_upload("203.0.113.1")
    assert queue.allow_upload("203.0.113.1")
    assert not queue.allow_upload("203.0.113.1")
    assert queue.allow_upload("203.0.113.2")
    buckets = list(queue.redis.scan_iter(f"{queue.settings.prefix}:rate:*"))
    assert len(buckets) == 2
    assert all(
        0 < queue.redis.ttl(bucket) <= queue.settings.rate_window_seconds
        for bucket in buckets
    )


def test_terminal_failure_and_dead_letter_are_idempotent(backend: Backend) -> None:
    from uuid import UUID

    upload = sample()
    slug = backend.submit(upload)
    scan_id = UUID(upload["scan_id"])
    queue = backend.queue
    queue.ensure_group()
    [job] = queue.read("test-consumer")
    factory = sessions(backend.engine)
    assert mark_failed(factory, scan_id)
    with backend.engine.connect() as connection:
        before = connection.scalar(text("SELECT failed_at FROM scans"))
    assert before is not None
    assert mark_failed(factory, scan_id)
    with backend.engine.connect() as connection:
        assert connection.scalar(text("SELECT failed_at FROM scans")) == before
    rejected = Job(job.message_id, job.fields, queue.settings.max_attempts)
    queue.reject(rejected, scan_id, "database_error")
    queue.reject(rejected, scan_id, "database_error")
    assert queue.redis.xlen(queue.dead_letter) == 1
    assert queue.redis.xlen(queue.stream) == 0
    assert backend.request(f"/v1/reports/{slug}")[1]["status"] == "failed"
