import hashlib
import hmac
import os
import re
import secrets
import struct
from collections.abc import Mapping
from pathlib import Path
from tempfile import NamedTemporaryFile

from probe.asn import Prefix

SALT = re.compile(r"[0-9a-fA-F]{64}")


def parse_salt(value: str) -> bytes:
    if SALT.fullmatch(value) is None:
        raise ValueError(
            "The deployment network salt must contain 64 hexadecimal characters."
        )
    return bytes.fromhex(value)


def deployment_salt(env: Mapping[str, str] = os.environ) -> bytes:
    if configured := env.get("NETPASSPORT_NETWORK_SALT"):
        return parse_salt(configured)
    configured_path = env.get("PROBE_NETWORK_SALT_FILE")
    target = (
        Path(configured_path).expanduser()
        if configured_path
        else Path.home() / ".netpassport" / "probe-network-salt"
    )
    try:
        return parse_salt(target.read_text(encoding="ascii").strip())
    except FileNotFoundError:
        target.parent.mkdir(parents=True, exist_ok=True)

    with NamedTemporaryFile(
        mode="w", encoding="ascii", dir=target.parent, delete=False
    ) as handle:
        temporary = Path(handle.name)
        handle.write(secrets.token_hex(32))
    try:
        try:
            os.link(temporary, target)
        except FileExistsError:
            # Another probe process initialized the same deployment volume.
            return parse_salt(target.read_text(encoding="ascii").strip())
        return parse_salt(target.read_text(encoding="ascii").strip())
    finally:
        temporary.unlink()


def key_material(prefix: Prefix, asn: int | None) -> bytes:
    expected = 24 if prefix.version == 4 else 48
    if prefix.prefixlen != expected:
        raise ValueError("The network key requires a masked /24 or /48 prefix.")
    header = struct.pack("!BIB", prefix.version, asn or 0, prefix.prefixlen)
    return (
        b"netpassport/crowd/v1\0"
        + header
        + prefix.network_address.packed[: expected // 8]
    )


def crowd_key(salt: bytes, prefix: Prefix, asn: int | None) -> str:
    return hmac.new(salt, key_material(prefix, asn), hashlib.sha256).hexdigest()
