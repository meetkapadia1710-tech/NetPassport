import asyncio
import json
from pathlib import Path
from uuid import uuid4

import pytest
from typer.testing import CliRunner

from netpassport import cli
from netpassport.history import HistoryStore, PendingUpload
from netpassport.models import CheckEntry, ScanReport
from netpassport.scan import ProbeMismatch
from netpassport.transport import ProbeTarget
from netpassport.upload import (
    BACKOFF,
    UploadReply,
    api_base,
    build_upload_payload,
    connected_ssid,
    delete_token,
    network_key,
    try_upload,
    validate_public_label,
)
from netpassport.upload_schema import ScanUpload, delete_key
from netpassport.windows import CommandResult

pytestmark = pytest.mark.unit
API = "http://127.0.0.1:8000"
SSID = "Private School Network"
MAC = "02:33:44:55:66:77"
IP = "192.168.20.18"
PUBLIC_IP = "93.184.216.87"
SHARED = "c" * 64


def test_payload_strips_raw_ssid_ip_mac_and_unsanitized_check_errors() -> None:
    report = ScanReport(
        duration_ms=1200,
        checks=[
            CheckEntry(
                name="wifi",
                module="M2",
                status="ok",
                error=f"{SSID} {MAC}",
                value={"ssid": SSID, "bssid": MAC, "local_ip": IP, "band_ghz": 5.0},
            ),
            CheckEntry(
                name="tcp_22",
                module="M4",
                status="fail",
                error=PUBLIC_IP,
                value={"reason": "refused", "handshake_ms": IP},
            ),
            CheckEntry(
                name="traceroute",
                module="M3",
                status="ok",
                value={
                    "hops": [
                        {"hop": 1, "rtt_ms": [0.5, None, 1.0], "ip": IP, "mac": MAC}
                    ]
                },
            ),
            CheckEntry(
                name="asn",
                module="M3",
                status="ok",
                value={
                    "asn": 64496,
                    "asn_name": "Example ISP",
                    "country": "US",
                    "ip": PUBLIC_IP,
                },
            ),
        ],
    )
    payload = build_upload_payload(report, SHARED, None, "School")
    wire = payload.model_dump_json(exclude_none=True)
    assert ScanUpload.model_validate_json(wire) == payload
    data = json.loads(wire)
    assert set(data) == {
        "scan_id",
        "created_at",
        "duration_ms",
        "network_key",
        "asn",
        "label",
        "checks",
    }
    assert data["asn"] == 64496
    assert data["label"] == "School"
    assert len(data["network_key"]) == 64
    assert data["network_key"] == SHARED
    assert all(
        secret not in wire for secret in (SSID, MAC, IP, PUBLIC_IP, "Example ISP")
    )
    assert {entry["name"]: entry["value"] for entry in data["checks"]} == {
        "wifi": {"band_ghz": 5.0},
        "tcp_22": {"reason": "refused"},
        "traceroute": {"hops": [{"hop": 1, "rtt_ms": [0.5, None, 1.0]}]},
        "asn": {"asn": 64496},
    }
    assert all("error" not in entry for entry in data["checks"])


def test_network_key_is_shared_by_default_and_private_on_opt_in() -> None:
    ids = uuid4(), uuid4()
    first, second = b"a" * 32, b"b" * 32
    assert (
        network_key(SHARED, first, ids[0])
        == network_key(SHARED, second, ids[1])
        == SHARED
    )
    private = network_key(SHARED, first, ids[0], private=True)
    assert private != SHARED
    assert private == network_key(SHARED, first, ids[1], private=True)
    assert private != network_key(SHARED, second, ids[0], private=True)
    assert network_key(None, first, ids[0]) != network_key(None, first, ids[1])
    assert network_key(None, first, ids[0]) != network_key(None, second, ids[0])


def test_public_label_rejects_explicit_wifi_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def mock_netsh(*args: str) -> CommandResult:
        assert args == ("netsh.exe", "wlan", "show", "interfaces")
        return CommandResult(0, f"Name : Radio\n State : connected\n SSID : {SSID}\n")

    monkeypatch.setattr("netpassport.upload.run_command", mock_netsh)
    with pytest.raises(ValueError, match="label distinct"):
        asyncio.run(validate_public_label(SSID, platform="win32"))


def test_windows_ssid_is_read_from_connected_interface_only() -> None:
    interfaces = (
        "\r\n Name : Radio 1\r\n State : disconnected\r\n SSID : Ignore me\r\n"
        " Name : Radio 2\r\n State : CONNECTED\r\n"
        f" BSSID : {MAC}\r\n SSID : {SSID}\r\n"
    )
    assert connected_ssid(interfaces) == SSID
    assert connected_ssid("There is no wireless interface on the system.") is None


def test_retry_backoff_schedule_stops_after_budget() -> None:
    calls: list[PendingUpload] = []
    pauses: list[float] = []
    job = PendingUpload(uuid4(), API, "{}")

    def unavailable(pending: PendingUpload) -> UploadReply:
        calls.append(pending)
        raise ConnectionRefusedError

    result = try_upload(job, send=unavailable, pause=pauses.append)
    assert result.status == "queued"
    assert calls == [job] * (len(BACKOFF) + 1)
    assert pauses == [0.25, 0.5, 1.0]


def test_retry_sends_identical_payload_and_returns_a_valid_report_link() -> None:
    job = PendingUpload(uuid4(), API, '{"scan_id":"example"}')
    calls: list[PendingUpload] = []
    pauses: list[float] = []
    replies = iter(
        [UploadReply(503, b""), UploadReply(202, b'{"slug":"a123456789012345"}')]
    )

    def send(pending: PendingUpload) -> UploadReply:
        calls.append(pending)
        return next(replies)

    result = try_upload(job, send=send, pause=pauses.append)
    assert calls == [job, job]
    assert pauses == [0.25]
    assert result.status == "uploaded"
    assert result.report_url == f"{API}/v1/reports/a123456789012345"


def test_permanent_rejections_and_long_rate_limits_do_not_retry() -> None:
    job = PendingUpload(uuid4(), API, "{}")

    def fail_on_pause(seconds: float) -> None:
        pytest.fail("Unexpected retry")

    assert (
        try_upload(job, lambda _: UploadReply(422, b""), fail_on_pause).status
        == "rejected"
    )
    assert (
        try_upload(job, lambda _: UploadReply(429, b"", 60), fail_on_pause).status
        == "queued"
    )


@pytest.mark.parametrize(
    "url",
    [
        "file:///state",
        "http://user@127.0.0.1",
        "https://example.test?data=secret",
        "http://",
        "http://app.example.net",
        "http://192.0.2.10:8000",
    ],
)
def test_api_url_rejects_non_origin_credentials_or_remote_http(url: str) -> None:
    with pytest.raises(ValueError, match="API base URL"):
        api_base(url)


def test_api_url_allows_loopback_http_and_remote_https() -> None:
    assert api_base("http://localhost:8000/") == "http://localhost:8000"
    assert api_base("http://127.0.0.1:8000") == "http://127.0.0.1:8000"
    assert api_base("https://app.example.net/") == "https://app.example.net"


def test_saved_queue_is_scoped_to_original_api_and_completion_clears_payload(
    tmp_path: Path,
) -> None:
    store = HistoryStore(tmp_path / "history.sqlite3")
    report = ScanReport(duration_ms=0, checks=[])
    origin = api_base("HTTP://127.0.0.1:8000/")
    job = PendingUpload(report.scan_id, origin, '{"queued":true}')
    store.record(report)
    store.enqueue(job)
    reloaded = HistoryStore(store.path)
    assert reloaded.salt() == store.salt()
    assert reloaded.pending(API) == [job]
    assert reloaded.pending("https://another.example") == []
    url = f"{API}/v1/reports/a123456789012345"
    reloaded.finish(report.scan_id, "uploaded", url, None)
    reloaded.finish(report.scan_id, "queued", None, "stale duplicate")
    assert reloaded.pending(API) == []
    with reloaded.connection() as connection:
        [row] = connection.execute("SELECT payload, error FROM history").fetchall()
    assert row == (None, None)
    [item] = reloaded.recent(10)
    assert (item.status, item.report_url) == ("uploaded", url)


@pytest.mark.parametrize(
    ("value", "port", "expected"),
    [
        ("localhost", None, ProbeTarget("localhost", 18000)),
        ("probe.example.net", None, ProbeTarget("probe.example.net", 8000)),
        ("probe.example.net", 18000, ProbeTarget("probe.example.net", 18000)),
        ("http://127.0.0.1:18000", None, ProbeTarget("127.0.0.1", 18000)),
        ("http://localhost:18000/", None, ProbeTarget("localhost", 18000)),
        ("http://[::1]:18000", None, ProbeTarget("::1", 18000)),
    ],
)
def test_probe_target_accepts_urls_and_hostnames(
    value: str, port: int | None, expected: ProbeTarget
) -> None:
    assert ProbeTarget.from_host(value, port) == expected


@pytest.mark.parametrize(
    "value",
    [
        "https://probe.example.net",
        "http://probe.example.net:8000",
        "http://192.0.2.10:8000",
        "http://user@127.0.0.1",
        "http://127.0.0.1/v1/probe/config",
        "http://127.0.0.1?x=1",
        "http://",
        "http://127.0.0.1:99999",
    ],
)
def test_probe_target_rejects_invalid_and_remote_http_urls(value: str) -> None:
    with pytest.raises(ValueError):
        ProbeTarget.from_host(value, None)


def test_cli_scan_reads_probe_and_api_env_vars_and_flags(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[tuple[ProbeTarget, str | None]] = []

    async def fake_scan(
        target: ProbeTarget,
        *args: object,
        api_url: str | None = None,
        **kwargs: object,
    ) -> ScanReport:
        seen.append((target, api_url))
        return ScanReport(duration_ms=10, checks=[])

    def fake_upload(
        report: ScanReport,
        store: HistoryStore,
        target: ProbeTarget,
        origin: str,
        *args: object,
    ) -> None:
        seen[-1] = (target, origin)

    monkeypatch.setattr(cli, "scan_probe", fake_scan)
    monkeypatch.setattr(cli, "upload_scan", fake_upload)
    monkeypatch.setenv("NETPASSPORT_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("NETPASSPORT_PROBE_URL", "probe.example.net")
    monkeypatch.setenv("NETPASSPORT_API_URL", "https://app.example.net")

    runner = CliRunner()
    env_result = runner.invoke(cli.app, ["scan", "--upload", "--yes"])
    assert env_result.exit_code == 0, env_result.output
    assert seen[-1] == (
        ProbeTarget("probe.example.net", 8000),
        "https://app.example.net",
    )

    flag_result = runner.invoke(
        cli.app,
        [
            "scan",
            "--probe",
            "localhost",
            "--upload",
            "--api",
            "https://override.example.net:8443",
            "--yes",
        ],
    )
    assert flag_result.exit_code == 0, flag_result.output
    assert seen[-1] == (
        ProbeTarget("localhost", 18000),
        "https://override.example.net:8443",
    )


@pytest.mark.parametrize("probe", ["probe.example.net", "192.0.2.10"])
def test_cli_requires_the_api_that_belongs_to_a_remote_probe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, probe: str
) -> None:
    scans: list[str | None] = []

    async def fake_scan(
        *args: object, api_url: str | None = None, **kwargs: object
    ) -> ScanReport:
        scans.append(api_url)
        return ScanReport(duration_ms=10, checks=[])

    monkeypatch.setattr(cli, "scan_probe", fake_scan)
    monkeypatch.setenv("NETPASSPORT_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("NETPASSPORT_PROBE_URL", raising=False)
    monkeypatch.delenv("NETPASSPORT_API_URL", raising=False)
    runner = CliRunner()

    refused = runner.invoke(cli.app, ["scan", "--probe", probe])
    assert refused.exit_code == 2
    assert "NETPASSPORT_API_URL" in refused.output
    empty = runner.invoke(cli.app, ["scan", "--probe", probe, "--api", ""])
    assert empty.exit_code == 2
    assert scans == []

    local = runner.invoke(cli.app, ["scan", "--probe", "localhost"])
    assert local.exit_code == 0, local.output
    assert scans == ["http://127.0.0.1:8000"]


def test_cli_explains_an_api_that_describes_another_probe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    async def mismatch(*args: object, **kwargs: object) -> ScanReport:
        raise ProbeMismatch("The API describes another probe.")

    monkeypatch.setattr(cli, "scan_probe", mismatch)
    monkeypatch.setenv("NETPASSPORT_STATE_DIR", str(tmp_path))
    result = CliRunner().invoke(
        cli.app,
        ["scan", "--probe", "probe.example.net", "--api", "http://127.0.0.1:8000"],
    )
    assert result.exit_code == 2
    assert "describes another probe" in result.output


def test_delete_token_is_private_to_one_install_and_one_scan() -> None:
    report = ScanReport(
        duration_ms=0, checks=[CheckEntry(name="tcp_22", module="M4", status="ok")]
    )
    salt = b"a" * 32
    token = delete_token(salt, report.scan_id)
    assert token == delete_token(salt, report.scan_id)
    assert token != delete_token(b"b" * 32, report.scan_id)
    assert token != delete_token(salt, uuid4())
    payload = build_upload_payload(report, SHARED, None, delete_salt=salt)
    assert payload.delete_key == delete_key(token)
    assert payload.network_key == SHARED
    wire = payload.model_dump_json(exclude_none=True)
    assert token not in wire and salt.hex() not in wire


def uploaded_report(tmp_path: Path) -> tuple[HistoryStore, ScanReport, str]:
    store = HistoryStore(tmp_path / "history.sqlite3")
    report = ScanReport(duration_ms=0, checks=[])
    url = f"{API}/v1/reports/a123456789012345"
    store.record(report)
    store.enqueue(PendingUpload(report.scan_id, API, "{}"))
    store.finish(report.scan_id, "uploaded", url, None)
    return store, report, url


def test_cli_deletes_only_after_confirmation_and_updates_history(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store, report, _ = uploaded_report(tmp_path)
    calls: list[tuple[object, ...]] = []

    def fake_delete(*args: object) -> None:
        calls.append(args)

    monkeypatch.setattr(cli, "delete_report", fake_delete)
    monkeypatch.setenv("NETPASSPORT_STATE_DIR", str(tmp_path))
    runner = CliRunner()

    declined = runner.invoke(cli.app, ["delete", str(report.scan_id)], input="n\n")
    assert declined.exit_code == 0 and "Nothing deleted." in declined.output
    unknown = runner.invoke(cli.app, ["delete", str(uuid4()), "--yes"])
    assert unknown.exit_code == 2
    assert calls == []

    deleted = runner.invoke(cli.app, ["delete", str(report.scan_id)], input="y\n")
    assert deleted.exit_code == 0 and "Report deleted." in deleted.output
    assert calls == [(API, report.scan_id, store.salt())]
    [item] = store.recent(10)
    assert (item.status, item.report_url) == ("deleted", None)
    assert runner.invoke(cli.app, ["delete", str(report.scan_id)]).exit_code == 2


def test_failed_delete_keeps_the_report_in_history(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store, report, url = uploaded_report(tmp_path)

    def refuse(api_url: str) -> None:
        raise ConnectionRefusedError

    monkeypatch.setattr("netpassport.upload.connect", refuse)
    monkeypatch.setenv("NETPASSPORT_STATE_DIR", str(tmp_path))
    result = CliRunner().invoke(cli.app, ["delete", str(report.scan_id), "--yes"])
    assert result.exit_code == 1
    assert "Report not deleted. Backend unavailable." in result.output
    [item] = store.recent(10)
    assert (item.status, item.report_url) == ("uploaded", url)
