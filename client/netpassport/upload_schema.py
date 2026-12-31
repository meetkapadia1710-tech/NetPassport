import hashlib
import ipaddress
import re
from datetime import UTC, datetime
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    field_validator,
    model_validator,
)

from netpassport.models import Module, Status

MAX_SCAN_BYTES = 64 * 1024
MAX_ASN = 4_294_967_294
# Dates near year 1 or 9999 can leave Python's range once converted to UTC.
EARLIEST_SCAN = datetime(2000, 1, 1, tzinfo=UTC)
LATEST_SCAN = datetime(2100, 1, 1, tzinfo=UTC)
Asn = Annotated[int, Field(strict=True, ge=1, le=MAX_ASN)] | Literal["unknown"]
METRICS: dict[str, tuple[Module, frozenset[str]]] = {
    "udp_quality": (
        "M1",
        frozenset(
            {
                "packets_sent",
                "packets_received",
                "loss_pct",
                "latency_ms",
                "jitter_ms",
                "loss_status",
                "latency_status",
                "jitter_status",
            }
        ),
    ),
    "upload_throughput": ("M1", frozenset({"upload_mbps", "bytes"})),
    "gateway_reachability": ("M2", frozenset({"reachable"})),
    "captive_portal": ("M2", frozenset({"http_status"})),
    "wifi": ("M2", frozenset({"band_ghz", "channel", "signal_pct"})),
    "ipv4_reachability": ("M3", frozenset({"reachable", "connect_ms"})),
    "ipv6_reachability": ("M3", frozenset({"reachable", "connect_ms"})),
    "path_mtu": (
        "M3",
        frozenset(
            {
                "max_payload_bytes",
                "likely_mtu_bytes",
                "confirmed_payload_bytes",
                "ping_state",
            }
        ),
    ),
    "traceroute": ("M3", frozenset({"hops", "destination_reached"})),
    "asn": ("M3", frozenset({"asn"})),
    **dict.fromkeys(
        (f"tcp_{port}" for port in (22, 25, 465, 587, 80, 443, 993)),
        ("M4", frozenset({"reason", "handshake_ms", "possible_retransmit"})),
    ),
    **dict.fromkeys(
        (f"udp_{port}" for port in (53, 443, 3478, 5000)),
        ("M4", frozenset({"reason", "echoed"})),
    ),
    "quic": ("M5", frozenset({"reason", "version_negotiation"})),
    "stun": ("M5", frozenset({"reason", "family"})),
    "dns": ("M5", frozenset({"reason", "records_checked", "nxdomain"})),
    "dns_system": ("M5", frozenset({"reason", "records_checked", "nxdomain"})),
    "tls_interception": ("M5", frozenset({"reason", "fingerprint_matches"})),
}
BOOLEAN_FIELDS = {
    "reachable",
    "destination_reached",
    "possible_retransmit",
    "echoed",
    "version_negotiation",
    "nxdomain",
    "fingerprint_matches",
}
STATUS_VALUES = frozenset({"ok", "warn", "fail", "skip"})
CODES = {
    "loss_status": STATUS_VALUES,
    "latency_status": STATUS_VALUES,
    "jitter_status": STATUS_VALUES,
    "family": frozenset({"IPv4", "IPv6"}),
    "ping_state": frozenset(
        {"reply", "fragmented", "timeout", "unreachable", "unrecognized_output"}
    ),
    "reason": frozenset(
        {
            "timeout",
            "refused",
            "unreachable",
            "unexpected_echo",
            "unexpected_reply",
            "unexpected_dns_answer",
            "dns_error",
            "wildcarded_nxdomain",
            "expected_nxdomain",
            "filtered_or_modified",
            "tls_error",
            "fingerprint_mismatch",
        }
    ),
}
MAC_ADDRESS = re.compile(
    r"(?i)(?<![a-f0-9])(?:(?:[a-f0-9]{2}[:-]){5}[a-f0-9]{2}|"
    r"(?:[a-f0-9]{4}\.){2}[a-f0-9]{4}|[a-f0-9]{12})(?![a-f0-9])"
)
IPV4_TOKEN = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
IPV6_TOKEN = re.compile(r"[0-9a-f:.]+(?:%[\w-]+)?", re.IGNORECASE | re.ASCII)


def contains_address(value: str) -> bool:
    if MAC_ADDRESS.search(value):
        return True
    for token in (*IPV4_TOKEN.findall(value), *IPV6_TOKEN.findall(value)):
        if "." not in token and ":" not in token:
            continue
        try:
            ipaddress.ip_address(token.rstrip("."))
        except ValueError:
            continue
        return True
    return False


def is_measurement(value: JsonValue) -> bool:
    return value is None or (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and 0 <= value <= 1e9
    )


def valid_hop(value: JsonValue) -> bool:
    if not isinstance(value, dict) or value.keys() != {"hop", "rtt_ms"}:
        return False
    hop, times = value["hop"], value["rtt_ms"]
    return (
        type(hop) is int
        and 1 <= hop <= 255
        and isinstance(times, list)
        and len(times) == 3
        and all(map(is_measurement, times))
    )


def valid_metric(name: str, value: JsonValue) -> bool:
    if name in BOOLEAN_FIELDS:
        return type(value) is bool
    if name in CODES:
        return isinstance(value, str) and value in CODES[name]
    if name == "asn":
        return value == "unknown" or (type(value) is int and 1 <= value <= MAX_ASN)
    if name == "hops":
        return (
            isinstance(value, list) and len(value) <= 30 and all(map(valid_hop, value))
        )
    return is_measurement(value)


class UploadedCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=40)
    module: Module
    status: Status
    value: dict[str, JsonValue] = Field(default_factory=dict)
    error: None = None

    @model_validator(mode="after")
    def validate_metrics(self) -> Self:
        spec = METRICS.get(self.name)
        if spec is None or self.module != spec[0]:
            raise ValueError("Unknown check or module")
        allowed = spec[1]
        if any(
            name not in allowed or not valid_metric(name, value)
            for name, value in self.value.items()
        ):
            raise ValueError("Unapproved check metric")
        return self


def delete_key(token: str) -> str:
    """The public half of a delete token. The server stores only this."""
    return hashlib.sha256(token.encode()).hexdigest()


class ScanUpload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: UUID
    created_at: AwareDatetime
    duration_ms: int = Field(strict=True, ge=0, le=65_000)
    network_key: str = Field(pattern=r"^[a-f0-9]{64}$")
    asn: Asn
    label: str | None = Field(default=None, min_length=1, max_length=80)
    delete_key: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    checks: list[UploadedCheck] = Field(min_length=1, max_length=len(METRICS))

    @field_validator("created_at")
    @classmethod
    def validate_created_at(cls, value: datetime) -> datetime:
        if not EARLIEST_SCAN <= value < LATEST_SCAN:
            raise ValueError("Scan date is out of range")
        return value

    @field_validator("label")
    @classmethod
    def validate_label(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value or not value.isprintable() or contains_address(value):
            raise ValueError("Use a printable label without IP or MAC addresses")
        return value

    @model_validator(mode="after")
    def unique_checks(self) -> Self:
        if len({entry.name for entry in self.checks}) != len(self.checks):
            raise ValueError("Duplicate check name")
        return self
