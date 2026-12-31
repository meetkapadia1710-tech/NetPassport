from collections import defaultdict
from collections.abc import Mapping, Sequence
from functools import lru_cache
from importlib.resources import files
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from netpassport.models import AppId, AppVerdict, Assessment, CheckEntry, Status

APP_IDS = {"git_ssh", "email", "video_call", "exam_portal", "web"}
STATUS_RANK: dict[Status, int] = {"fail": 0, "skip": 1, "warn": 2, "ok": 3}
SCORE_CREDIT: dict[Status, int] = {"fail": 0, "skip": 0, "warn": 1, "ok": 2}
UNANSWERED_PING = {"timeout", "unreachable", "unrecognized_output"}
Evidence = Mapping[str, Sequence[CheckEntry]]
Failure = Literal["risky", "blocked"]
CheckName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]*$")]


class RuleModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Fallback(RuleModel):
    """Evidence that can stand in for a requirement nothing could measure."""

    checks: tuple[str, ...] = Field(min_length=1)
    ok_reason: str = Field(min_length=1)


class Requirement(RuleModel):
    checks: tuple[str, ...] = Field(min_length=1)
    label: str = Field(min_length=1)
    failed_reason: str = Field(min_length=1)
    skipped_reason: str | None = Field(default=None, min_length=1)
    on_fail: Failure = "blocked"
    optional: bool = False
    fallback: Fallback | None = None


class AppRule(RuleModel):
    app: AppId
    label: str = Field(min_length=1)
    ok_reason: str = Field(min_length=1)
    requirements: tuple[Requirement, ...] = Field(min_length=1)


class ScoreWeight(RuleModel):
    checks: tuple[CheckName, ...] = Field(min_length=1)
    points: int = Field(gt=0, le=100)


class RuleSet(RuleModel):
    minimum_mtu: int = Field(ge=68, le=65_535)
    apps: tuple[AppRule, ...]
    weights: tuple[ScoreWeight, ...]

    @model_validator(mode="after")
    def validate_rules(self) -> Self:
        if (
            len(self.apps) != len(APP_IDS)
            or {rule.app for rule in self.apps} != APP_IDS
        ):
            raise ValueError("Rules must contain each application exactly once")
        if sum(weight.points for weight in self.weights) != 100:
            raise ValueError("Score weights must sum to 100")
        return self


@lru_cache(maxsize=1)
def load_rules() -> RuleSet:
    resource = files("netpassport").joinpath("verdict_rules.yaml")
    return RuleSet.model_validate_json(resource.read_text(encoding="utf-8"))


def index_checks(checks: Sequence[CheckEntry]) -> Evidence:
    entries: dict[str, list[CheckEntry]] = defaultdict(list)
    for check in checks:
        entries[check.name].append(check)
    return entries


def mtu_status(entry: CheckEntry, minimum: int) -> Status:
    if entry.status in {"fail", "skip"}:
        return entry.status
    exact = entry.value.get("likely_mtu_bytes")
    if type(exact) is int and exact > 0:
        return "ok" if exact >= minimum else "fail"
    lower = entry.value.get("confirmed_payload_bytes")
    if type(lower) is int and lower >= 0 and lower + 28 >= minimum:
        return "ok"
    if lower is None and entry.value.get("ping_state") in UNANSWERED_PING:
        return "skip"
    return "warn"


def evidence_status(checks: Evidence, selector: str, minimum_mtu: int) -> Status:
    name, _, metric = selector.partition(".")
    states: list[Status] = []
    for entry in checks.get(name, ()):
        if not metric:
            state = entry.status
        elif name == "path_mtu" and metric == "sanity":
            state = mtu_status(entry, minimum_mtu)
        else:
            value = entry.value.get(metric)
            state = (
                value
                if isinstance(value, str) and value in STATUS_RANK
                else (entry.status)
            )
        states.append(state)
    return min(states, key=STATUS_RANK.__getitem__, default="skip")


def app_verdict(rule: AppRule, checks: Evidence, minimum_mtu: int) -> AppVerdict:
    risky_reason: str | None = None
    ok_reason = rule.ok_reason
    for requirement in rule.requirements:
        states = {
            evidence_status(checks, name, minimum_mtu) for name in requirement.checks
        }
        if "ok" in states or (requirement.optional and states == {"skip"}):
            continue
        fallback = requirement.fallback
        if (
            fallback is not None
            and states == {"skip"}
            and any(
                evidence_status(checks, name, minimum_mtu) == "ok"
                for name in fallback.checks
            )
        ):
            ok_reason = fallback.ok_reason
            continue
        if states == {"fail"}:
            reason = requirement.failed_reason
            if requirement.on_fail == "blocked":
                return AppVerdict(
                    app=rule.app, label=rule.label, status="blocked", reason=reason
                )
        elif "warn" in states:
            reason = f"{requirement.label} showed problems."
        else:
            reason = (
                requirement.skipped_reason
                or f"{requirement.label} could not be verified."
            )
        if risky_reason is None:
            risky_reason = reason
    if risky_reason is not None:
        return AppVerdict(
            app=rule.app, label=rule.label, status="risky", reason=risky_reason
        )
    return AppVerdict(app=rule.app, label=rule.label, status="ok", reason=ok_reason)


def weighted_score(checks: Evidence, rules: RuleSet) -> int:
    return (
        sum(
            weight.points
            * max(
                SCORE_CREDIT[evidence_status(checks, name, rules.minimum_mtu)]
                for name in weight.checks
            )
            for weight in rules.weights
        )
        // 2
    )


def assess(checks: Sequence[CheckEntry], rules: RuleSet) -> Assessment:
    evidence = index_checks(checks)
    return Assessment(
        score=weighted_score(evidence, rules),
        verdicts=tuple(
            app_verdict(rule, evidence, rules.minimum_mtu) for rule in rules.apps
        ),
    )
