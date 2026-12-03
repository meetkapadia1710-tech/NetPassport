import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
pytestmark = pytest.mark.e2e


@pytest.fixture
def verdict_probe(request: pytest.FixtureRequest) -> Iterator[int]:
    env = {**os.environ, "PROBE_VERDICT_CHAOS": json.dumps(request.param)}

    def compose(*args: str, timeout: int) -> None:
        result = subprocess.run(
            ["docker", "compose", "--profile", "test", *args],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr

    try:
        compose(
            "up", "-d", "--wait", "--wait-timeout", "30", "probe-verdict", timeout=45
        )
        yield 48000
    finally:
        compose("rm", "--stop", "--force", "probe-verdict", timeout=15)


@pytest.mark.parametrize(
    ("verdict_probe", "expected", "reason", "unaffected"),
    [
        pytest.param(
            {"tcp:22": {"mode": "refuse"}},
            "Git push over SSH: blocked",
            "The probe did not respond on SSH port 22.",
            ("Exam portal: ok", "Email: ok"),
            id="ssh-refused",
        ),
        pytest.param(
            {"udp:5000": {"drop_pct": 100}},
            "Video calls: risky",
            "Packet loss was too high for reliable calls.",
            ("Git push over SSH: ok", "Exam portal: ok"),
            id="media-packet-loss",
        ),
        pytest.param(
            {"tls": {"mode": "wrong_cert"}},
            "Exam portal: blocked",
            "The TLS certificate check failed.",
            ("Git push over SSH: ok", "Email: ok"),
            id="wrong-certificate",
        ),
        pytest.param(
            {"dns": {"mode": "dns_tamper"}},
            "Web browsing: blocked",
            "Probe DNS answers could not be trusted.",
            ("Exam portal: blocked", "Email: ok"),
            id="dns-tamper",
        ),
    ],
    indirect=["verdict_probe"],
)
def test_cli_prints_verdict_from_real_chaos_scan(
    verdict_probe: int,
    expected: str,
    reason: str,
    unaffected: tuple[str, str],
    tmp_path: Path,
) -> None:
    entry = shutil.which("netpassport", path=str(Path(sys.executable).parent))
    assert entry is not None
    result = subprocess.run(
        [entry, "scan", "--probe", "127.0.0.1", "--config-port", str(verdict_probe)],
        cwd=ROOT,
        env={**os.environ, "NETPASSPORT_STATE_DIR": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=65,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    lines = result.stdout.splitlines()
    assert expected in lines, result.stdout
    assert lines[lines.index(expected) + 1].strip() == reason
    assert set(unaffected) <= set(lines)
    score_line = next(line for line in lines if line.startswith("Network score"))
    assert re.fullmatch(r"Network score: (?:100|[0-9]{1,2})/100", score_line)
