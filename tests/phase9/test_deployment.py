import os
import secrets
import subprocess
import sys
from pathlib import Path

import pytest

from probe.service import CERT, fingerprint

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.integration
@pytest.mark.parametrize("valid_pin", [True, False])
def test_windows_verifier_checks_every_local_probe_listener(valid_pin: bool) -> None:
    result = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-File",
            "scripts/verify-deploy.ps1",
            "-ProbeHost",
            "127.0.0.1",
            "-ConfigPort",
            "18000",
            "-Fingerprint",
            fingerprint(CERT) if valid_pin else "0" * 64,
            "-Python",
            sys.executable,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == (0 if valid_pin else 1), result.stdout + result.stderr
    assert result.stdout.count("TCP echo") == 8
    assert result.stdout.count("UDP echo") == 4
    assert "UDP DNS" in result.stdout
    assert result.stdout.count("FAIL") == (0 if valid_pin else 2)
    assert "TLS SHA-256" in result.stdout


@pytest.mark.integration
def test_production_compose_resolves_to_expected_host_ports() -> None:
    import json

    env = {**os.environ, "NETPASSPORT_PROBE_BIND": "192.0.2.10"}
    for name in ("POSTGRES_PASSWORD", "REDIS_PASSWORD", "RATE_SECRET", "NETWORK_SALT"):
        env[f"NETPASSPORT_{name}"] = secrets.token_hex(32)
    output = subprocess.check_output(
        [
            "docker",
            "compose",
            "-f",
            "docker-compose.yml",
            "-f",
            "compose.production.yml",
            "config",
            "--format",
            "json",
        ],
        cwd=ROOT,
        env=env,
        text=True,
        timeout=25,
    )
    services = json.loads(output)["services"]
    assert not services["postgres"].get("ports")
    assert not services["redis"].get("ports")
    for name, published in (("api", "18001"), ("web", "5173")):
        [mapping] = services[name]["ports"]
        assert (mapping["host_ip"], mapping["published"]) == ("127.0.0.1", published)
    ports = services["probe"]["ports"]
    expected = {
        *(("tcp", n) for n in (22, 25, 80, 443, 465, 587, 993, 8000, 8080, 8443)),
        *(("udp", n) for n in (53, 443, 3478, 5000)),
    }
    assert {(row["protocol"], row["target"]) for row in ports} == expected
    assert all(int(row["published"]) == row["target"] for row in ports)
    assert all(row["host_ip"] == "192.0.2.10" for row in ports)
    assert services["probe"]["environment"]["PROBE_PORT_OFFSET"] == "0"
    assert "NETPASSPORT_NETWORK_SALT" in services["probe"]["environment"]
    for name in ("api", "worker", "probe", "postgres", "redis", "web"):
        assert services[name]["restart"] == "unless-stopped"
    assert services["migrate"]["restart"] == "no"
