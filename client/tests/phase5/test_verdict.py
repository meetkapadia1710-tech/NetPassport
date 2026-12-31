import json
from collections.abc import Mapping
from random import Random

import pytest
from pydantic import JsonValue, ValidationError

from netpassport.models import AppId, CheckEntry, Status, VerdictStatus
from netpassport.verdict import (
    RuleSet,
    assess,
    index_checks,
    load_rules,
    weighted_score,
)

pytestmark = pytest.mark.unit
BASELINE: dict[str, Status] = dict.fromkeys(
    (
        "tcp_22",
        "tcp_25",
        "tcp_465",
        "tcp_587",
        "tcp_993",
        "tcp_443",
        "udp_3478",
        "stun",
        "udp_quality",
        "dns",
        "tls_interception",
        "path_mtu",
    ),
    "ok",
)


def check(
    name: str, status: Status, value: dict[str, JsonValue] | None = None
) -> CheckEntry:
    if value is None and name == "path_mtu" and status == "ok":
        value = {"likely_mtu_bytes": 1500}
    return CheckEntry(name=name, module="M4", status=status, value=value or {})


def baseline(edits: Mapping[str, Status | None]) -> list[CheckEntry]:
    statuses: dict[str, Status | None] = dict(BASELINE)
    statuses.update(edits)
    return [
        check(name, status) for name, status in statuses.items() if status is not None
    ]


@pytest.mark.parametrize(
    ("app", "edits", "status", "reason"),
    [
        ("git_ssh", {}, "ok", "responded on SSH port 22"),
        ("git_ssh", {"tcp_22": "fail"}, "blocked", "did not respond on SSH port 22"),
        ("git_ssh", {"tcp_22": "warn"}, "risky", "showed problems"),
        ("git_ssh", {"tcp_22": "skip"}, "risky", "could not be verified"),
        ("git_ssh", {"tcp_22": None}, "risky", "could not be verified"),
        ("email", {}, "ok", "outgoing mail port and secure IMAP responded"),
        ("email", {"tcp_25": "fail", "tcp_465": "fail"}, "ok", "outgoing mail port"),
        (
            "email",
            {"tcp_25": "fail", "tcp_465": "fail", "tcp_587": "fail"},
            "blocked",
            "All three outgoing mail ports failed",
        ),
        (
            "email",
            {"tcp_25": "fail", "tcp_465": "fail", "tcp_587": None},
            "risky",
            "Outgoing mail could not be verified",
        ),
        (
            "email",
            {"tcp_25": "fail", "tcp_465": "fail", "tcp_587": "warn"},
            "risky",
            "Outgoing mail showed problems",
        ),
        ("email", {"tcp_993": "fail"}, "blocked", "Secure IMAP port 993"),
        ("email", {"tcp_993": "skip"}, "risky", "Secure IMAP could not be verified"),
        ("video_call", {}, "ok", "low packet loss and jitter"),
        ("video_call", {"udp_3478": "fail"}, "blocked", "video UDP port did not echo"),
        (
            "video_call",
            {"udp_3478": "skip"},
            "risky",
            "Video UDP echo could not be verified",
        ),
        ("video_call", {"stun": "fail"}, "risky", "STUN binding check failed"),
        ("video_call", {"stun": "warn"}, "risky", "STUN showed problems"),
        ("video_call", {"udp_quality": "fail"}, "risky", "Packet loss was too high"),
        (
            "video_call",
            {"udp_quality": None},
            "risky",
            "Packet loss could not be verified",
        ),
        ("exam_portal", {}, "ok", "expected TLS certificate passed"),
        ("exam_portal", {"tcp_443": "fail"}, "blocked", "HTTPS port did not respond"),
        ("exam_portal", {"dns": "fail"}, "blocked", "DNS answers could not be trusted"),
        (
            "exam_portal",
            {"tls_interception": "fail"},
            "blocked",
            "TLS certificate check failed",
        ),
        (
            "exam_portal",
            {"tls_interception": "skip"},
            "risky",
            "TLS certificate could not be verified",
        ),
        (
            "exam_portal",
            {"dns_system": "fail"},
            "risky",
            "system resolver filtered or changed",
        ),
        (
            "exam_portal",
            {"dns_system": "skip"},
            "ok",
            "expected TLS certificate passed",
        ),
        (
            "exam_portal",
            {"tcp_443": "warn", "tls_interception": "fail"},
            "blocked",
            "TLS certificate check failed",
        ),
        ("web", {}, "ok", "MTU met the minimum"),
        ("web", {"tcp_443": "fail"}, "blocked", "HTTPS port did not respond"),
        ("web", {"dns": "fail"}, "blocked", "DNS answers could not be trusted"),
        (
            "web",
            {"tls_interception": "fail"},
            "blocked",
            "TLS certificate check failed",
        ),
        (
            "web",
            {"tls_interception": "skip"},
            "risky",
            "TLS certificate could not be verified",
        ),
        ("web", {"path_mtu": "fail"}, "risky", "MTU could not support"),
        ("web", {"path_mtu": "skip"}, "risky", "Path MTU could not be verified"),
        ("web", {"path_mtu": "warn"}, "risky", "Path MTU showed problems"),
        ("web", {"dns_system": "fail"}, "risky", "system resolver filtered or changed"),
        ("web", {"dns_system": "warn"}, "risky", "System DNS showed problems"),
    ],
)
def test_app_verdict_table(
    app: AppId, edits: dict[str, Status | None], status: VerdictStatus, reason: str
) -> None:
    verdicts = assess(baseline(edits), load_rules()).verdicts
    verdict = next(item for item in verdicts if item.app == app)
    assert verdict.status == status
    assert reason in verdict.reason
    assert len(verdict.reason.splitlines()) == 1


@pytest.mark.parametrize(
    ("status", "value", "expected"),
    [
        ("ok", {"likely_mtu_bytes": 1279}, "risky"),
        ("ok", {"likely_mtu_bytes": 1280}, "ok"),
        ("warn", {"confirmed_payload_bytes": 1252}, "ok"),
        ("warn", {"confirmed_payload_bytes": 1251}, "risky"),
        ("warn", {"likely_mtu_bytes": True}, "risky"),
        ("fail", {"likely_mtu_bytes": 1500}, "risky"),
    ],
)
def test_mtu_boundary(
    status: Status, value: dict[str, JsonValue], expected: VerdictStatus
) -> None:
    entries = baseline({"path_mtu": None}) + [check("path_mtu", status, value)]
    verdict = next(
        item for item in assess(entries, load_rules()).verdicts if item.app == "web"
    )
    assert verdict.status == expected


@pytest.mark.parametrize(
    ("mtu", "upload", "expected", "reason"),
    [
        # Nothing answered ping, so a completed bulk upload is the evidence.
        (("warn", {"ping_state": "timeout"}), "ok", "ok", "large upload got through"),
        (
            ("warn", {"ping_state": "unreachable", "confirmed_payload_bytes": None}),
            "ok",
            "ok",
            "large upload got through",
        ),
        (("skip", {}), "ok", "ok", "large upload got through"),
        (("warn", {"ping_state": "timeout"}), "fail", "risky", "could not be verified"),
        (("warn", {"ping_state": "timeout"}), None, "risky", "could not be verified"),
        # Ping did measure a problem, so the upload cannot hide it.
        (("ok", {"likely_mtu_bytes": 1279}), "ok", "risky", "could not support"),
        (
            ("warn", {"ping_state": "timeout", "confirmed_payload_bytes": 1000}),
            "ok",
            "risky",
            "showed problems",
        ),
        (("warn", {"ping_state": "fragmented"}), "ok", "risky", "showed problems"),
        (("ok", {"likely_mtu_bytes": 1500}), "ok", "ok", "MTU met the minimum"),
    ],
)
def test_web_uses_the_upload_only_when_ping_was_not_answered(
    mtu: tuple[Status, dict[str, JsonValue]],
    upload: Status | None,
    expected: VerdictStatus,
    reason: str,
) -> None:
    entries = baseline({"path_mtu": None, "upload_throughput": upload})
    report = assess([*entries, check("path_mtu", *mtu)], load_rules())
    verdict = next(item for item in report.verdicts if item.app == "web")
    assert verdict.status == expected
    assert reason in verdict.reason


@pytest.mark.parametrize(
    ("loss", "jitter", "status", "reason"),
    [
        ("ok", "ok", "ok", "low packet loss and jitter"),
        ("warn", "ok", "risky", "Packet loss showed problems"),
        ("fail", "ok", "risky", "Packet loss was too high"),
        ("ok", "fail", "risky", "Jitter was too high"),
        ("ok", "warn", "risky", "Jitter showed problems"),
        ("ok", "skip", "risky", "Jitter could not be verified"),
    ],
)
def test_video_uses_individual_loss_and_jitter(
    loss: Status, jitter: Status, status: VerdictStatus, reason: str
) -> None:
    quality = check(
        "udp_quality", "fail", {"loss_status": loss, "jitter_status": jitter}
    )
    report = assess(baseline({"udp_quality": None}) + [quality], load_rules())
    verdict = next(item for item in report.verdicts if item.app == "video_call")
    assert verdict.status == status
    assert reason in verdict.reason


def test_score_examples_and_duplicate_handling() -> None:
    rules = load_rules()
    assert assess([], rules).score == 0
    assert assess(baseline({}), rules).score == 100
    assert assess(baseline({"tcp_22": "warn", "tcp_443": "fail"}), rules).score == 76
    assert assess(baseline({"tcp_587": "fail", "tcp_465": "fail"}), rules).score == 100
    duplicate = assess(baseline({}) + [check("tcp_22", "fail")], rules)
    assert duplicate.score == 88
    assert duplicate.verdicts[0].status == "blocked"


def test_score_properties_across_generated_scan_inputs() -> None:
    rules = load_rules()
    rng = Random(5)
    outcomes: tuple[Status, ...] = ("ok", "warn", "skip", "fail")
    checks = tuple(BASELINE) + ("dns_system", "unrecognized")
    for _ in range(250):
        entries = [
            check(name, rng.choice(outcomes))
            for name in checks
            for _ in range(rng.randrange(3))
        ]
        score = weighted_score(index_checks(entries), rules)
        assert 0 <= score <= 100
        for name in checks:
            modified = entries + [check(name, "fail", {"loss_status": "ok"})]
            assert weighted_score(index_checks(modified), rules) <= score


def test_rules_reject_incomplete_apps_and_weights() -> None:
    data = json.loads(load_rules().model_dump_json())
    with pytest.raises(ValidationError, match="each application exactly once"):
        RuleSet.model_validate_json(json.dumps({**data, "apps": data["apps"][:-1]}))
    with pytest.raises(ValidationError, match="sum to 100"):
        RuleSet.model_validate_json(
            json.dumps({**data, "weights": data["weights"][:-1]})
        )


@pytest.mark.parametrize(
    ("skipped_check", "expected_apps", "expected_reason", "expected_score"),
    [
        (
            "tls_interception",
            ("exam_portal", "web"),
            "TLS certificate could not be verified",
            88,
        ),
        (
            "dns",
            ("exam_portal", "web"),
            "Probe DNS could not be verified",
            86,
        ),
        (
            "path_mtu",
            ("web",),
            "Path MTU could not be verified",
            94,
        ),
        (
            "stun",
            ("video_call",),
            "STUN could not be verified",
            92,
        ),
        (
            "udp_3478",
            ("video_call",),
            "Video UDP echo could not be verified",
            92,
        ),
        (
            "udp_quality",
            ("video_call",),
            "Packet loss could not be verified",
            86,
        ),
    ],
)
def test_skipped_checks_never_produce_plain_ok_and_receive_zero_score(
    skipped_check: str,
    expected_apps: tuple[AppId, ...],
    expected_reason: str,
    expected_score: int,
) -> None:
    entries = baseline({skipped_check: None}) + [
        CheckEntry(
            name=skipped_check,
            module="M5",
            status="skip",
            error="skip: cannot verify",
        )
    ]
    report = assess(entries, load_rules())
    assert report.score == expected_score
    by_app = {item.app: item for item in report.verdicts}
    for app in expected_apps:
        assert by_app[app].status == "risky"
        assert expected_reason in by_app[app].reason
    for app, verdict in by_app.items():
        if app not in expected_apps:
            assert verdict.status == "ok"


@pytest.mark.parametrize(
    ("app", "expected_phrase"),
    [
        (
            "exam_portal",
            "Could not reach NetPassport's API to verify the certificate. "
            "This may be the network, not the exam portal.",
        ),
        (
            "web",
            "Could not reach NetPassport's API to verify the certificate. "
            "This may be the network, not the website.",
        ),
    ],
)
def test_skipped_tls_verdict_explains_unreachable_api_in_plain_english(
    app: AppId, expected_phrase: str
) -> None:
    report = assess(baseline({"tls_interception": "skip"}), load_rules())
    verdict = next(item for item in report.verdicts if item.app == app)
    assert verdict.status == "risky"
    assert expected_phrase.casefold() in verdict.reason.casefold()
    assert report.score == 88
