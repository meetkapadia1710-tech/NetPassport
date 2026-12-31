import asyncio
import json
from uuid import uuid4

import pytest
from fastapi import HTTPException, Request
from pydantic import JsonValue, ValidationError

from netpassport.upload_schema import MAX_SCAN_BYTES, ScanUpload
from netpassport_server.api import read_upload

pytestmark = pytest.mark.unit


def sample(value: dict[str, JsonValue] | None = None) -> dict[str, JsonValue]:
    return {
        "scan_id": str(uuid4()),
        "created_at": "2026-12-04T08:00:00Z",
        "duration_ms": 1200,
        "network_key": "c" * 64,
        "asn": 64496,
        "label": "Example Lab",
        "checks": [
            {"name": "tcp_22", "module": "M4", "status": "ok", "value": value or {}}
        ],
    }


def request_from(chunks: list[bytes], length: int | None = None) -> Request:
    headers = [] if length is None else [(b"content-length", str(length).encode())]
    remaining = iter(enumerate(chunks))

    async def receive() -> dict[str, object]:
        index, data = next(remaining)
        return {
            "type": "http.request",
            "body": data,
            "more_body": index + 1 < len(chunks),
        }

    return Request({"type": "http", "headers": headers}, receive)


def test_accepts_valid_payload() -> None:
    data = sample({"handshake_ms": 61.7, "possible_retransmit": False})
    body = json.dumps(data).encode()
    parsed = asyncio.run(read_upload(request_from([body])))
    assert parsed.model_dump(mode="json", exclude_none=True) == data


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("ssid", "Campus Private"),
        ("public_ip", "93.184.216.87"),
        ("local_ip", "192.168.1.11"),
        ("mac", "02:33:44:55:66:77"),
        ("assessment", {"score": 100}),
        ("network_key", "192.168.1.11"),
        ("delete_key", "not a hash"),
        ("asn", True),
        ("duration_ms", "1200"),
        ("created_at", "2026-12-04T08:00:00"),
        ("created_at", "9999-12-31T23:59:59-01:00"),
        ("created_at", "0001-01-01T00:00:00+01:00"),
        ("created_at", "1999-12-31T23:59:59Z"),
        ("created_at", "2100-01-01T00:00:00Z"),
        ("label", "Campus 93.184.216.87"),
        ("label", "Campus [2001:db8::7]"),
        ("label", "Campus 0233.4455.6677"),
    ],
)
def test_top_level_privacy_and_schema_fields(key: str, value: JsonValue) -> None:
    with pytest.raises(ValidationError):
        ScanUpload.model_validate({**sample(), key: value})


@pytest.mark.parametrize(
    "value",
    [
        {"SSID": "Campus Private"},
        {"local_ip": "192.168.1.11"},
        {"handshake_ms": "93.184.216.87"},
        {"handshake_ms": float("nan")},
        {"possible_retransmit": 1},
        {"reason": "Campus Private"},
    ],
)
def test_nested_fields_reject_raw_identifiers_and_invalid_values(
    value: dict[str, JsonValue],
) -> None:
    with pytest.raises(ValidationError):
        ScanUpload.model_validate(sample(value))


def test_trace_without_addresses_passes_and_address_is_rejected() -> None:
    trace: dict[str, JsonValue] = {"hop": 1, "rtt_ms": [1.3, None, 2.3]}
    upload: dict[str, JsonValue] = {
        **sample(),
        "checks": [
            {
                "name": "traceroute",
                "module": "M3",
                "status": "ok",
                "value": {"hops": [trace], "destination_reached": True},
            },
        ],
    }
    assert ScanUpload.model_validate(upload).checks[0].value["hops"] == [trace]
    trace["ip"] = "93.184.216.87"
    with pytest.raises(ValidationError):
        ScanUpload.model_validate(upload)


def test_upload_rejects_duplicate_checks_and_free_form_error() -> None:
    check = {"name": "tcp_22", "module": "M4", "status": "fail"}
    with pytest.raises(ValidationError, match="Duplicate"):
        ScanUpload.model_validate({**sample(), "checks": [check, check]})
    with pytest.raises(ValidationError):
        ScanUpload.model_validate(
            {**sample(), "checks": [{**check, "error": "Private access"}]}
        )


@pytest.mark.parametrize(
    ("chunks", "length"),
    [([b"unread"], MAX_SCAN_BYTES + 1), ([b"x" * MAX_SCAN_BYTES, b"y"], None)],
)
def test_payload_limit_with_content_length_and_streaming(
    chunks: list[bytes], length: int | None
) -> None:
    with pytest.raises(HTTPException) as error:
        asyncio.run(read_upload(request_from(chunks, length)))
    assert error.value.status_code == 413


def test_validation_failure_does_not_echo_the_payload() -> None:
    data = {**sample(), "public_ip": "93.184.216.87"}
    with pytest.raises(HTTPException) as error:
        asyncio.run(read_upload(request_from([json.dumps(data).encode()])))
    assert error.value.status_code == 422
    assert "93.184.216.87" not in str(error.value)
