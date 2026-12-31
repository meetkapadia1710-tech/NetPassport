import http.client
import json
import os
import socket
import subprocess
import sys
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryFile
from threading import Barrier, Event
from time import monotonic
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from psycopg import sql
from sqlalchemy import Engine, func, inspect, select, text
from uvicorn import Config as UvicornConfig
from uvicorn import Server

from netpassport.models import utc_now
from netpassport.upload_schema import ScanUpload, delete_key
from netpassport_server.api import create_app
from netpassport_server.queue import ScanQueue, redis_connection
from netpassport_server.settings import Settings, database, sessions
from netpassport_server.store import create_scan, publish_pending, requeue_lost
from netpassport_server.tables import CheckRow, Network, NetworkStat, Scan, VerdictRow

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]
COMPOSE_ADMIN = "postgresql://netpassport:netpassport_local@127.0.0.1:15432/postgres"
TABLES = {"networks", "scans", "checks", "verdicts", "network_stats"}


@contextmanager
def isolated_database() -> Iterator[str]:
    name = f"netpassport_test_{uuid4().hex}"
    identifier = sql.Identifier(name)
    with psycopg.connect(COMPOSE_ADMIN, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(identifier))
        try:
            yield COMPOSE_ADMIN.replace(
                "postgresql://", "postgresql+psycopg://"
            ).replace("/postgres", f"/{name}", 1)
        finally:
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(identifier))


def migration_config(url: str) -> Config:
    config = Config(str(ROOT / "server" / "alembic.ini"))
    config.attributes["database_url"] = url
    return config


def bind_listener(port: int) -> socket.socket:
    listener = socket.socket()
    try:
        if sys.platform != "win32":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
    except OSError:
        listener.close()
        raise
    return listener


def wait_for[T](
    observe: Callable[[], T | None], description: str, seconds: float = 18
) -> T:
    deadline = monotonic() + seconds
    tick = Event()
    while monotonic() < deadline:
        result = observe()
        if result is not None:
            return result
        tick.wait(0.05)
    pytest.fail(f"Timed out waiting for {description}")


@contextmanager
def launch(
    args: list[str], env: dict[str, str], *, stdin: int | None = None
) -> Iterator[tuple[subprocess.Popen[bytes], Any]]:
    executable = sys.executable
    if sys.platform == "win32" and sys.prefix != sys.base_prefix:
        # Match CPython's Windows multiprocessing launcher so kill() targets
        # the interpreter running the worker and keeps the venv imports.
        executable = str(getattr(sys, "_base_executable", sys.executable))
        env = {**env, "__PYVENV_LAUNCHER__": sys.executable}
    with TemporaryFile() as log:
        process = subprocess.Popen(
            [executable, "-u", *args],
            cwd=ROOT,
            env=env,
            stdin=stdin,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            yield process, log
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def sample(*, ssh_ok: bool = True) -> dict[str, Any]:
    checks = [
        {"name": "tcp_22", "module": "M4", "status": "ok" if ssh_ok else "fail"},
        {"name": "tcp_443", "module": "M4", "status": "ok"},
        {"name": "dns", "module": "M5", "status": "ok"},
        {"name": "tls_interception", "module": "M5", "status": "ok"},
        {
            "name": "path_mtu",
            "module": "M3",
            "status": "ok",
            "value": {"likely_mtu_bytes": 1500},
        },
    ]
    return {
        "scan_id": str(uuid4()),
        "created_at": utc_now().isoformat(),
        "duration_ms": 2000,
        "network_key": "b" * 64,
        "asn": 64496,
        "label": "Campus Lab",
        "checks": checks,
    }


@dataclass
class Backend:
    port: int
    env: dict[str, str]
    engine: Engine
    queue: ScanQueue
    listener: socket.socket

    def request(
        self, path: str, body: dict[str, Any] | None = None, *, timeout: float = 15
    ) -> tuple[int, Any]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            if body is None:
                connection.request("GET", path)
            else:
                connection.request(
                    "POST",
                    path,
                    json.dumps(body).encode(),
                    {"Content-Type": "application/json"},
                )
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def submit(self, contents: dict[str, Any]) -> str:
        status, reply = self.request("/v1/scans", contents)
        assert status == 202, reply
        return str(reply["slug"])

    def ready(self, slug: str) -> dict[str, Any] | None:
        status, reply = self.request(f"/v1/reports/{slug}")
        assert status == 200, reply
        assert reply["status"] != "failed", reply
        return dict(reply) if reply["status"] == "ready" else None

    def counts(self) -> dict[str, int]:
        with sessions(self.engine)() as session:
            return {
                table.__tablename__: session.scalar(
                    select(func.count()).select_from(table)
                )
                or 0
                for table in (Scan, CheckRow, VerdictRow, Network, NetworkStat)
            }

    @contextmanager
    def worker(self) -> Iterator[subprocess.Popen[bytes]]:
        with launch(["-m", "netpassport_server.worker"], self.env) as (process, log):
            try:
                yield process
            except pytest.fail.Exception as error:
                log.seek(0)
                output = log.read().decode(errors="replace")
                pytest.fail(f"{error}. Worker exit code: {process.poll()}\n{output}")

    @contextmanager
    def api(self) -> Iterator[None]:
        # Hand the bound socket to Uvicorn without a free-port handoff or a
        # Windows Python subprocess startup before the listener can accept.
        if self.listener.fileno() == -1:
            self.listener = bind_listener(self.port)
        server = Server(
            UvicornConfig(
                create_app(Settings.load(self.env)),
                access_log=False,
                proxy_headers=False,
                log_config=None,
                lifespan="on",
                timeout_graceful_shutdown=5,
            )
        )
        with self.listener, ThreadPoolExecutor(max_workers=1) as executor:
            running = executor.submit(server.run, sockets=[self.listener])

            def health() -> bool | None:
                if running.done():
                    running.result()
                    pytest.fail("The test API stopped before reporting readiness")
                if not server.started:
                    return None
                status, response = self.request("/healthz", timeout=5)
                assert status == 200, response
                return True

            try:
                wait_for(health, "the test API")
                yield
            finally:
                server.should_exit = True
                running.result(timeout=10)


@pytest.fixture
def rate_limit(request: pytest.FixtureRequest) -> int:
    return int(getattr(request, "param", 120))


@pytest.fixture
def backend_environment(rate_limit: int) -> Iterator[Backend]:
    with isolated_database() as url:
        command.upgrade(migration_config(url), "head")
        engine = database(url)
        prefix = f"netpassport-test-{uuid4().hex}"
        env = {
            **os.environ,
            "NETPASSPORT_DATABASE_URL": url,
            "NETPASSPORT_REDIS_URL": "redis://127.0.0.1:16379/13",
            "NETPASSPORT_PROBE_URL": "http://127.0.0.1:18000",
            "NETPASSPORT_QUEUE_PREFIX": prefix,
            "NETPASSPORT_RATE_SECRET": "phase-six-test",
            "NETPASSPORT_RATE_LIMIT": str(rate_limit),
            "NETPASSPORT_RATE_WINDOW": "60",
            "NETPASSPORT_RECLAIM_MS": "200",
            "NETPASSPORT_MAX_ATTEMPTS": "3",
            "PGAPPNAME": prefix,
        }
        settings = Settings.load(env)
        redis = redis_connection(settings.redis_url)
        with bind_listener(0) as listener:
            port = int(listener.getsockname()[1])
            host = Backend(port, env, engine, ScanQueue(redis, settings), listener)
            try:
                yield host
            finally:
                keys = list(redis.scan_iter(match=f"{prefix}:*"))
                if keys:
                    redis.delete(*keys)
                redis.close()
                engine.dispose()


@pytest.fixture
def backend(backend_environment: Backend) -> Iterator[Backend]:
    with backend_environment.api():
        yield backend_environment


def test_migrations_upgrade_and_downgrade_empty_database() -> None:
    with isolated_database() as url:
        engine = database(url)
        cfg = migration_config(url)
        try:
            assert inspect(engine).get_table_names() == []
            command.upgrade(cfg, "head")
            assert set(inspect(engine).get_table_names()) == TABLES | {
                "alembic_version"
            }
            command.check(cfg)
            command.downgrade(cfg, "base")
            assert not (set(inspect(engine).get_table_names()) & TABLES)
            command.upgrade(cfg, "head")
            assert set(inspect(engine).get_table_names()) == TABLES | {
                "alembic_version"
            }
        finally:
            engine.dispose()


def test_scan_report_and_crowd_endpoints(backend: Backend) -> None:
    payload = sample(ssh_ok=False)
    slug = backend.submit(payload)
    assert backend.request(f"/v1/reports/{slug}")[1]["status"] == "pending"
    assert backend.queue.redis.xlen(backend.queue.stream) == 1
    with backend.worker():
        report = wait_for(lambda: backend.ready(slug), "a processed report")
    assert {item["app"]: item["status"] for item in report["verdicts"]}[
        "git_ssh"
    ] == "blocked"
    assert report["score"] == 50
    assert report["network"]["label"] == "Campus Lab"
    assert report["network"]["asn"] == 64496
    assert "network_key" not in report["network"]
    assert backend.counts() == {
        "scans": 1,
        "checks": 5,
        "verdicts": 5,
        "networks": 1,
        "network_stats": 5,
    }
    network_id = report["network"]["id"]
    for query in ("campus", "AS64496"):
        assert backend.request(f"/v1/networks/search?q={query}")[1] == [
            {**report["network"], "scans": 1}
        ]
    summary = backend.request(f"/v1/networks/{network_id}/summary")[1]
    assert summary["scans"] == 1
    app_result = backend.request("/v1/apps/git_ssh/networks")[1]
    assert app_result[0]["stats"] == {
        "app": "git_ssh",
        "status": "blocked",
        "ok": 0,
        "risky": 0,
        "blocked": 1,
        "scans": 1,
    }
    assert backend.request("/v1/reports/missing")[0] == 404
    config = backend.request("/v1/probe/config")
    assert config[0] == 200 and config[1]["tls_port"] == 18443


def test_post_retry_and_duplicate_delivery_are_idempotent(backend: Backend) -> None:
    payload = sample()
    slug = backend.submit(payload)
    assert backend.submit(payload) == slug
    assert (
        backend.request("/v1/scans", {**payload, "label": "Different Site"})[0] == 409
    )
    backend.queue.publish(UUID(payload["scan_id"]))
    with backend.worker():
        wait_for(lambda: backend.ready(slug), "first processing")
        wait_for(
            lambda: (
                True if backend.queue.redis.xlen(backend.queue.stream) == 0 else None
            ),
            "acknowledgement of both deliveries",
        )
    assert backend.counts() == {
        "scans": 1,
        "checks": 5,
        "verdicts": 5,
        "networks": 1,
        "network_stats": 5,
    }
    stats = backend.request("/v1/apps/git_ssh/networks")[1][0]["stats"]
    assert stats["ok"] == stats["scans"] == 1


def test_worker_backfills_unpublished_scan_from_postgres(backend: Backend) -> None:
    slug = create_scan(sessions(backend.engine), ScanUpload.model_validate(sample()))
    assert backend.queue.redis.xlen(backend.queue.stream) == 0
    with backend.worker():
        wait_for(lambda: backend.ready(slug), "outbox backfill")
    assert backend.counts()["scans"] == 1


def test_unreadable_stored_date_does_not_stall_the_worker(backend: Backend) -> None:
    factory = sessions(backend.engine)
    damaged = ScanUpload.model_validate(sample())
    create_scan(factory, damaged)
    # Rows stored before dates were range-checked can hold a year past 9999.
    with backend.engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE scans SET created_at = CAST(:stored AS timestamptz), "
                "payload = jsonb_set(payload, '{created_at}', to_jsonb(:sent ::text))"
            ),
            {
                "stored": "10000-01-01 00:59:59+00",
                "sent": "9999-12-31T23:59:59-01:00",
            },
        )
    healthy = create_scan(factory, ScanUpload.model_validate(sample()))
    with backend.worker():
        wait_for(lambda: backend.ready(healthy), "the scan behind a damaged row")
        [(_, fields)] = wait_for(
            lambda: backend.queue.redis.xrange(backend.queue.dead_letter) or None,
            "the damaged row to be set aside",
        )
    assert fields is not None
    assert fields["scan_id"] == str(damaged.scan_id)
    assert fields["reason"] == "invalid_payload"


def test_scan_is_requeued_after_redis_loses_its_job(backend: Backend) -> None:
    lost, recent = sample(), sample()
    slugs = [backend.submit(payload) for payload in (lost, recent)]
    backend.queue.redis.delete(backend.queue.stream)
    with backend.engine.begin() as connection:
        connection.execute(
            text("UPDATE scans SET queued_at = queued_at - interval '5 minutes'")
        )
        connection.execute(
            text("UPDATE scans SET queued_at = now() WHERE id = :id"),
            {"id": recent["scan_id"]},
        )
    with backend.worker():
        wait_for(lambda: backend.ready(slugs[0]), "the scan Redis lost")
    # A scan queued moments ago is given time before it counts as lost.
    assert backend.ready(slugs[1]) is None
    assert backend.counts()["verdicts"] == 5


def test_unfinished_jobs_are_not_requeued_while_redis_holds_them(
    backend: Backend,
) -> None:
    backend.submit(sample())
    factory = sessions(backend.engine)
    with backend.engine.begin() as connection:
        connection.execute(
            text("UPDATE scans SET queued_at = queued_at - interval '5 minutes'")
        )
    requeue_lost(factory, backend.queue)
    publish_pending(factory, backend.queue)
    assert backend.queue.redis.xlen(backend.queue.stream) == 1


def test_network_is_named_by_its_most_used_label(backend: Backend) -> None:
    def name_after(label: str | None) -> str | None:
        slug = backend.submit({**sample(), "label": label})
        name: str | None = backend.request(f"/v1/reports/{slug}")[1]["network"]["label"]
        return name

    assert name_after(None) is None
    assert name_after("Prank name") == "Prank name"
    assert name_after("Campus Lab") == "Prank name"
    assert name_after(None) == "Prank name"
    assert name_after("Campus Lab") == "Campus Lab"
    assert name_after("Prank name") == "Prank name"
    assert backend.counts()["networks"] == 1


def erase(backend: Backend, scan_id: str, authorization: str | None) -> int:
    connection = http.client.HTTPConnection("127.0.0.1", backend.port, timeout=15)
    headers = {"Authorization": authorization} if authorization is not None else {}
    try:
        connection.request("DELETE", f"/v1/scans/{scan_id}", headers=headers)
        return connection.getresponse().status
    finally:
        connection.close()


def test_uploader_can_delete_a_scan_and_its_crowd_counts(backend: Backend) -> None:
    kept = {**sample(), "label": "Campus Lab"}
    removed = {**sample(ssh_ok=False), "label": "Prank name"}
    removed["delete_key"] = delete_key("uploader secret")
    slug = backend.submit(removed)
    with backend.worker():
        wait_for(lambda: backend.ready(slug), "the scan to delete")
        kept_slug = backend.submit(kept)
        report = wait_for(lambda: backend.ready(kept_slug), "the scan to keep")
    assert report["network"]["label"] == "Prank name"
    assert "delete_key" not in json.dumps(backend.request(f"/v1/reports/{slug}")[1])

    scan_id = removed["scan_id"]
    for refused in (None, "Bearer", "Bearer wrong", "Basic uploader secret"):
        assert erase(backend, scan_id, refused) == 404
    # The stored hash is not itself a working token.
    assert erase(backend, scan_id, f"Bearer {removed['delete_key']}") == 404
    # A scan uploaded without a delete key cannot be deleted by anyone.
    assert erase(backend, kept["scan_id"], "Bearer uploader secret") == 404
    assert backend.counts()["scans"] == 2

    assert erase(backend, scan_id, "Bearer uploader secret") == 204
    assert erase(backend, scan_id, "Bearer uploader secret") == 404
    assert backend.request(f"/v1/reports/{slug}")[0] == 404
    assert backend.counts() == {
        "scans": 1,
        "checks": 5,
        "verdicts": 5,
        "networks": 1,
        "network_stats": 5,
    }
    [ssh] = backend.request("/v1/apps/git_ssh/networks")[1]
    assert ssh["network"]["label"] == "Campus Lab"
    assert (ssh["stats"]["blocked"], ssh["stats"]["scans"]) == (0, 1)


def test_deleting_the_last_processed_scan_leaves_no_empty_counts(
    backend: Backend,
) -> None:
    removed = {**sample(), "delete_key": delete_key("uploader secret")}
    queued = {**sample(), "delete_key": delete_key("uploader secret")}
    slug = backend.submit(removed)
    with backend.worker():
        wait_for(lambda: backend.ready(slug), "the scan to delete")
    backend.submit(queued)
    assert erase(backend, removed["scan_id"], "Bearer uploader secret") == 204
    assert backend.request("/v1/apps/git_ssh/networks") == (200, [])

    # Nothing about the network outlives its last scan, even a queued one.
    assert erase(backend, queued["scan_id"], "Bearer uploader secret") == 204
    assert set(backend.counts().values()) == {0}
    assert backend.request("/v1/networks/search?q=campus")[1] == []
    with backend.worker():
        wait_for(
            lambda: None if backend.queue.has_jobs() else True,
            "the deleted scan's job to be dropped",
        )
    assert backend.queue.redis.xlen(backend.queue.dead_letter) == 0
    assert set(backend.counts().values()) == {0}


def test_retry_matches_a_scan_stored_before_delete_keys(backend: Backend) -> None:
    payload = sample()
    slug = backend.submit(payload)
    with backend.engine.begin() as connection:
        connection.execute(text("UPDATE scans SET payload = payload - 'delete_key'"))
    assert backend.submit(payload) == slug


def test_poison_message_reaches_dead_letter_after_retries(backend: Backend) -> None:
    poisoned = "invalid-192.0.2.17"
    job = backend.queue.redis.xadd(backend.queue.stream, {"scan_id": poisoned})
    with backend.worker():
        records = wait_for(
            lambda: backend.queue.redis.xrange(backend.queue.dead_letter) or None,
            "dead-letter delivery",
        )
    [(record_id, fields)] = records
    assert record_id
    assert fields == {
        "message_id": job,
        "scan_id": "",
        "reason": "invalid_scan_id",
        "attempts": "3",
    }
    assert backend.queue.redis.xlen(backend.queue.stream) == 0
    assert poisoned not in json.dumps(records)


def test_killed_worker_is_recovered_after_restart(backend: Backend) -> None:
    payload = sample()
    slug = backend.submit(payload)
    scan_id = UUID(payload["scan_id"])

    def worker_waiting_for_row_lock() -> bool | None:
        with backend.engine.connect() as inspector:
            blocked = inspector.scalar(
                text(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity "
                    "WHERE application_name = :name AND wait_event_type = 'Lock')"
                ),
                {"name": backend.env["PGAPPNAME"]},
            )
        return True if blocked else None

    with backend.engine.begin() as lock:
        lock.execute(select(Scan.id).where(Scan.id == scan_id).with_for_update()).one()
        with backend.worker() as process:
            wait_for(
                worker_waiting_for_row_lock,
                "worker holding a Redis job during the row lock",
            )
            pending = backend.queue.redis.xpending(
                backend.queue.stream, backend.queue.group
            )
            assert pending["pending"] == 1
            process.kill()
            assert process.wait(timeout=5) != 0
    with backend.worker():
        wait_for(
            lambda: backend.ready(slug), "processing reclaimed after worker restart"
        )
    assert backend.counts() == {
        "scans": 1,
        "checks": 5,
        "verdicts": 5,
        "networks": 1,
        "network_stats": 5,
    }


@pytest.mark.parametrize("rate_limit", [2], indirect=True)
def test_per_ip_rate_limit_returns_429(backend: Backend) -> None:
    assert backend.request("/v1/scans", sample())[0] == 202
    assert backend.request("/v1/scans", sample())[0] == 202
    assert backend.request("/v1/scans", sample())[0] == 429
    assert backend.counts()["scans"] == 2
    keys = list(
        backend.queue.redis.scan_iter(match=f"{backend.queue.settings.prefix}:rate:*")
    )
    assert len(keys) == 1
    assert "127.0.0.1" not in keys[0]


def test_50_parallel_submissions_are_processed_exactly_once(backend: Backend) -> None:
    barrier = Barrier(50)

    def submit(index: int) -> str:
        barrier.wait(timeout=10)
        return backend.submit(sample(ssh_ok=index % 2 == 0))

    def all_processed() -> bool | None:
        with sessions(backend.engine)() as session:
            count = session.scalar(
                select(func.count())
                .select_from(Scan)
                .where(Scan.processed_at.is_not(None))
            )
        return True if count == 50 else None

    with backend.worker():
        with ThreadPoolExecutor(max_workers=50) as pool:
            slugs = list(pool.map(submit, range(50)))
        assert len(set(slugs)) == 50
        try:
            wait_for(all_processed, "all 50 reports", seconds=30)
        except pytest.fail.Exception as error:
            stream = backend.queue.stream
            redis = backend.queue.redis
            groups = redis.xinfo_groups(stream) if redis.exists(stream) else []
            pytest.fail(
                f"{error}. Rows: {backend.counts()}. "
                f"Stream length: {redis.xlen(stream)}. Consumer groups: {groups}. "
                f"Dead letters: {redis.xlen(backend.queue.dead_letter)}."
            )
    assert backend.counts() == {
        "scans": 50,
        "checks": 250,
        "verdicts": 250,
        "networks": 1,
        "network_stats": 5,
    }
    stats = backend.request("/v1/apps/git_ssh/networks")[1][0]["stats"]
    assert stats == {
        "app": "git_ssh",
        "status": "blocked",
        "ok": 25,
        "risky": 0,
        "blocked": 25,
        "scans": 50,
    }
