import subprocess
from pathlib import Path
from uuid import uuid4

import pytest

ROOT = Path(__file__).resolve().parents[2]


def compose_exec(service: str, *args: str) -> str:
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", service, *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout
    return result.stdout.strip()


@pytest.mark.integration
def test_postgres_executes_sql() -> None:
    result = compose_exec(
        "postgres",
        "psql",
        "-XAt",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "netpassport",
        "-d",
        "netpassport",
        "-c",
        "SELECT current_database(), "
        "current_setting('server_version_num')::int / 10000;",
    )
    assert result == "netpassport|16"


@pytest.mark.integration
def test_redis_round_trips_a_stream_entry() -> None:
    key = f"netpassport:phase0:{uuid4()}"
    try:
        entry_id = compose_exec(
            "redis", "redis-cli", "--raw", "XADD", key, "*", "scan_id", "phase0"
        )
        assert entry_id.split("-")[0].isdigit()
        result = compose_exec("redis", "redis-cli", "--raw", "XRANGE", key, "-", "+")
        assert result.splitlines() == [entry_id, "scan_id", "phase0"]
    finally:
        compose_exec("redis", "redis-cli", "DEL", key)
