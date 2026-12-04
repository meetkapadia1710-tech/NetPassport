import ipaddress
from pathlib import Path

import pytest

from probe.asn import client_prefix
from probe.network_group import crowd_key, deployment_salt, key_material

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    ("first", "second", "different", "packed_prefix"),
    [
        ("198.51.100.7", "198.51.100.199", "198.51.101.1", bytes([198, 51, 100])),
        (
            "2001:db8:abcd:1234::7",
            "2001:db8:abcd:4321::199",
            "2001:db8:abce::1",
            bytes.fromhex("20010db8abcd"),
        ),
    ],
)
def test_shared_key_material_keeps_asn_and_prefix_without_full_addresses(
    first: str, second: str, different: str, packed_prefix: bytes
) -> None:
    one = client_prefix(first, public_only=False)
    two = client_prefix(second, public_only=False)
    other = client_prefix(different, public_only=False)
    assert one is not None and two is not None and other is not None
    material = key_material(one, 64496)
    assert material.endswith(packed_prefix)
    assert material == key_material(two, 64496)
    assert ipaddress.ip_address(first).packed not in material
    assert ipaddress.ip_address(second).packed not in material
    assert all(raw not in material for raw in (first.encode(), second.encode()))
    salt = b"d" * 32
    assert crowd_key(salt, one, 64496) == crowd_key(salt, two, 64496)
    assert crowd_key(salt, one, 64496) != crowd_key(salt, other, 64496)
    assert crowd_key(salt, one, 64496) != crowd_key(salt, one, 64497)
    with pytest.raises(ValueError, match="masked"):
        key_material(ipaddress.ip_network(first), 64496)


def test_deployment_salt_persists_and_accepts_an_override(tmp_path: Path) -> None:
    file = tmp_path / "probe-network-salt"
    env = {"PROBE_NETWORK_SALT_FILE": str(file)}
    shared = deployment_salt(env)
    assert len(shared) == 32
    assert shared == deployment_salt(env)
    assert file.read_text(encoding="ascii") == shared.hex()
    assert deployment_salt({**env, "NETPASSPORT_NETWORK_SALT": "21" * 32}) == b"!" * 32
    assert deployment_salt(env) == shared
