import pytest

from probe.config import TCP_PORTS, UDP_PORTS, Chaos, load_config
from probe.service import CERT, fingerprint, public_config


@pytest.mark.unit
def test_defaults_and_public_config() -> None:
    config = load_config({})
    assert config.host == "127.0.0.1"
    assert config.tcp_ports == TCP_PORTS
    assert config.udp_ports == UDP_PORTS
    assert public_config(config) == {
        "port_offset": 0,
        "tcp_ports": list(TCP_PORTS),
        "udp_ports": list(UDP_PORTS),
        "dns_port": 53,
        "dns_zone": "netpassport.test",
        "http_port": 8000,
        "tls_port": 8443,
        "tls_fingerprint_sha256": fingerprint(CERT),
        "dns_records": {
            "probe.netpassport.test": {"A": "192.0.2.42", "AAAA": "2001:db8::42"},
            "echo.netpassport.test": {"A": "198.51.100.42"},
        },
    }


@pytest.mark.unit
def test_custom_ports_offset_and_chaos() -> None:
    config = load_config(
        {
            "PROBE_HOST": "0.0.0.0",
            "PROBE_PORT_OFFSET": "10000",
            "PROBE_TCP_PORTS": "22, 443",
            "PROBE_UDP_PORTS": "53, 443",
            "PROBE_HTTP_PORT": "8080",
            "PROBE_CHAOS": (
                '{"tcp:22":{"mode":"refuse"},"udp:443":{"drop_pct":35,"delay_ms":75}}'
            ),
        }
    )
    assert config.host == "0.0.0.0"
    assert config.port(22) == 10022
    assert public_config(config)["http_port"] == 18080
    assert public_config(config)["udp_ports"] == [10053, 10443]
    assert config.behavior("tcp:22") == Chaos("refuse")
    assert config.behavior("udp:443") == Chaos(delay_ms=75, drop_pct=35)
    assert config.behavior("tls") == Chaos()


@pytest.mark.unit
@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("PROBE_TCP_PORTS", "22,22", "unique"),
        ("PROBE_TCP_PORTS", "0", "range"),
        ("PROBE_PORT_OFFSET", "-1", "range"),
        ("PROBE_PORT_OFFSET", "60000", "range"),
        ("PROBE_HTTP_PORT", "22", "distinct"),
        ("PROBE_HTTP_PORT", "8443", "unique"),
        ("PROBE_CHAOS", "[]", "JSON object"),
        ("PROBE_CHAOS", '{"tcp:23":{}}', "Unknown chaos target"),
        ("PROBE_CHAOS", '{"udp:443":{"mode":"refuse"}}', "Invalid chaos mode"),
        ("PROBE_CHAOS", '{"tcp:22":{"mode":"wrong_cert"}}', "Invalid chaos mode"),
        ("PROBE_CHAOS", '{"tcp:22":{"drop_pct":1}}', "requires a datagram target"),
        ("PROBE_CHAOS", '{"udp:443":{"drop_pct":101}}', "Invalid drop_pct"),
        ("PROBE_CHAOS", '{"udp:443":{"drop_pct":true}}', "Invalid drop_pct"),
        ("PROBE_CHAOS", '{"dns":{"delay_ms":-1}}', "Invalid delay_ms"),
        ("PROBE_CHAOS", '{"tls":{"delay":1}}', "Invalid chaos settings"),
    ],
)
def test_invalid_config(name: str, value: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        load_config({name: value})


@pytest.mark.unit
@pytest.mark.parametrize(
    ("percentage", "roll", "drops"),
    [(0, 0.0, False), (35, 0.34999, True), (35, 0.35, False), (100, 0.99999, True)],
)
def test_drop_boundaries(percentage: int, roll: float, drops: bool) -> None:
    assert Chaos(drop_pct=percentage).drops(roll) is drops
