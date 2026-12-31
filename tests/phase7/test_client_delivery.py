import json
import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from uuid import UUID

import pytest

from netpassport.history import HistoryStore, PendingUpload
from netpassport.models import CheckEntry, ScanReport
from netpassport.upload import build_upload_payload, delete_report
from tests.phase6.test_backend_integration import Backend, wait_for
from tests.phase6.test_backend_integration import backend as backend
from tests.phase6.test_backend_integration import (
    backend_environment as backend_environment,
)
from tests.phase6.test_backend_integration import rate_limit as rate_limit

ROOT = Path(__file__).resolve().parents[2]


def cli(state: Path, *args: str, confirmation: str | None = None) -> str:
    executable = shutil.which("netpassport", path=str(Path(sys.executable).parent))
    assert executable is not None
    env = {**os.environ, "NETPASSPORT_STATE_DIR": str(state)}
    env.pop("NETPASSPORT_NETWORK_SALT", None)
    result = subprocess.run(
        [executable, *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=75,
        input=confirmation,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def origin(server: Backend) -> str:
    return f"http://127.0.0.1:{server.port}"


def previews(output: str) -> list[str]:
    return [line for line in output.splitlines() if line.startswith("{")]


def links(output: str) -> list[str]:
    return [
        line.removeprefix("Report: ")
        for line in output.splitlines()
        if line.startswith("Report: ")
    ]


@pytest.mark.integration
def test_offline_upload_replays_both_scans_after_api_restart(
    backend_environment: Backend, tmp_path: Path
) -> None:
    server = backend_environment
    base = origin(server)
    scan = ("scan", "--probe", "127.0.0.1", "--upload", "--api", base, "--yes")
    with server.api():
        assert server.request("/healthz") == (200, {"status": "ok"})
    with server.worker():
        offline = cli(tmp_path, *scan)
        assert "Queued locally" in offline
        assert links(offline) == []
        store = HistoryStore(tmp_path / "history.sqlite3")
        [queued] = store.pending(base)
        assert previews(offline) == [queued.payload]
        assert server.counts()["scans"] == 0
        assert "queued" in cli(tmp_path, "history")
        with server.api():
            online = cli(tmp_path, *scan)
            approved_payloads = previews(online)
            assert len(approved_payloads) == 2
            assert approved_payloads[0] == queued.payload
            assert all(
                "label" not in json.loads(payload) for payload in approved_payloads
            )
            returned_links = links(online)
            assert len(returned_links) == 2
            assert set(returned_links) <= set(
                line.strip() for line in cli(tmp_path, "history").splitlines()
            )
            slugs = [link.rsplit("/", 1)[1] for link in returned_links]
            reports = [
                wait_for(lambda: server.ready(slug), "a published report")
                for slug in slugs
            ]
            assert [report["scan_id"] for report in reports] == [
                json.loads(payload)["scan_id"] for payload in approved_payloads
            ]
            assert reports[0]["scan_id"] == str(queued.scan_id)
            assert store.pending(base) == []
            assert [item.status for item in store.recent(10)] == [
                "uploaded",
                "uploaded",
            ]
            assert server.counts()["scans"] == 2
            assert server.counts()["verdicts"] == 10


@pytest.mark.integration
def test_consent_declined_sends_neither_current_nor_queued_scan(
    backend: Backend, tmp_path: Path
) -> None:
    base = origin(backend)
    report = ScanReport(
        duration_ms=0, checks=[CheckEntry(name="tcp_22", module="M4", status="ok")]
    )
    store = HistoryStore(tmp_path / "history.sqlite3")
    stored_payload = build_upload_payload(report, None, store.salt()).model_dump_json(
        exclude_none=True
    )
    job = PendingUpload(report.scan_id, base, stored_payload)
    store.record(report)
    store.enqueue(job)
    output = cli(
        tmp_path,
        "scan",
        "--probe",
        "127.0.0.1",
        "--upload",
        "--api",
        base,
        confirmation="n\n",
    )
    assert "Upload declined. No scans sent." in output
    assert len(previews(output)) == 2
    assert previews(output)[0] == job.payload
    assert links(output) == []
    assert backend.counts()["scans"] == 0
    assert (
        list(
            backend.queue.redis.scan_iter(
                match=f"{backend.queue.settings.prefix}:rate:*"
            )
        )
        == []
    )
    assert store.pending(base) == [job]
    assert {item.status for item in store.recent(10)} == {"queued", "declined"}


@pytest.mark.integration
def test_two_installs_share_a_group_and_private_keys_stay_separate(
    backend: Backend, tmp_path: Path
) -> None:
    base = origin(backend)
    scan = ("scan", "--probe", "127.0.0.1", "--upload", "--api", base, "--yes")
    first, second = tmp_path / "first", tmp_path / "second"
    with backend.worker():
        outputs = [
            cli(first, *scan),
            cli(second, *scan),
            cli(first, *scan, "--private-network-key"),
            cli(second, *scan, "--private-network-key"),
        ]
        keys = [json.loads(previews(output)[0])["network_key"] for output in outputs]
        reports = [
            wait_for(
                lambda: backend.ready(links(output)[0].rsplit("/", 1)[1]),
                "grouped report",
            )
            for output in outputs
        ]
    assert keys[0] == keys[1]
    assert len({keys[0], keys[2], keys[3]}) == 3
    assert reports[0]["network"]["id"] == reports[1]["network"]["id"]
    assert (
        len(
            {
                reports[0]["network"]["id"],
                reports[2]["network"]["id"],
                reports[3]["network"]["id"],
            }
        )
        == 3
    )


@pytest.mark.integration
def test_only_the_uploading_install_can_delete_its_report(
    backend: Backend, tmp_path: Path
) -> None:
    base = origin(backend)
    uploader, other = tmp_path / "uploader", tmp_path / "other"
    output = cli(
        uploader, "scan", "--probe", "127.0.0.1", "--upload", "--api", base, "--yes"
    )
    payload = json.loads(previews(output)[0])
    scan_id, [link] = payload["scan_id"], links(output)
    report = link.removeprefix(base)
    assert backend.request(report)[0] == 200

    stranger = HistoryStore(other / "history.sqlite3")
    error = delete_report(base, UUID(scan_id), stranger.salt())
    assert error is not None and "no report that this installation" in error
    assert backend.request(report)[0] == 200

    assert "Nothing deleted" in cli(uploader, "delete", scan_id, confirmation="n\n")
    assert backend.request(report)[0] == 200
    assert "Report deleted." in cli(uploader, "delete", scan_id, "--yes")
    assert backend.request(report)[0] == 404
    assert backend.counts()["networks"] == 0
    history = cli(uploader, "history")
    assert "deleted" in history and link not in history


@pytest.fixture
def ssh_chaos() -> Iterator[int]:
    env = {**os.environ, "PROBE_VERDICT_CHAOS": '{"tcp:22":{"mode":"refuse"}}'}

    def compose(*args: str) -> None:
        result = subprocess.run(
            ["docker", "compose", "--profile", "test", *args],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr

    try:
        compose("up", "-d", "--wait", "--wait-timeout", "30", "probe-verdict")
        yield 48000
    finally:
        compose("rm", "--stop", "--force", "probe-verdict")


@pytest.mark.e2e
def test_chaos_scan_upload_shows_matching_verdict_in_shared_report(
    backend: Backend, ssh_chaos: int, tmp_path: Path
) -> None:
    base = origin(backend)
    with backend.worker():
        output = cli(
            tmp_path,
            "scan",
            "--probe",
            "127.0.0.1",
            "--config-port",
            str(ssh_chaos),
            "--api",
            base,
            "--upload",
            "--label",
            "Lab test",
            confirmation="y\n",
        )
        assert "Upload consent preview" in output
        assert "Your IP is not stored." in output
        assert "Git push over SSH: blocked" in output
        [payload] = previews(output)
        assert json.loads(payload)["label"] == "Lab test"
        [shared] = links(output)
        assert shared.startswith(base + "/v1/reports/")
        report = wait_for(
            lambda: backend.ready(shared.rsplit("/", 1)[1]), "the shared chaos report"
        )
    assert report["scan_id"] == json.loads(payload)["scan_id"]
    assert report["network"]["label"] == "Lab test"
    verdicts = {verdict["app"]: verdict["status"] for verdict in report["verdicts"]}
    assert verdicts["git_ssh"] == "blocked"
    assert verdicts["exam_portal"] == "ok"
