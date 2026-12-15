import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

NonceStatus = Literal["fresh", "expired", "unknown", "replayed", "unchecked"]
TokenStatus = Literal["valid", "invalid", "expired", "revoked"]


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Release(Strict):
    release_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{4,80}$")
    dataset: Literal["rides", "fares", "support"]
    template: str | None = Field(None, max_length=64)
    unit: str | None = Field(None, max_length=32)
    contributions_bounded: bool | None = None
    target: str | None = Field(None, max_length=80)
    query_digest: str | None = Field(None, pattern=r"^[a-f0-9]{64}$")


class Context(Strict):
    spent: int | None = Field(None, ge=0)
    seen: bool | None = None


class RuleHit(Strict):
    rule_id: str
    title: str
    weight: int
    reason: str


class Decision(Strict):
    verdict: Literal["allow", "deny"]
    risk_score: int = Field(ge=0, le=100)
    rule_hits: list[RuleHit]
    policy_version: str
    cost_micro: int | None
    remaining_micro: int | None
    pool: str


class Case(Strict):
    id: str
    description: str
    request: Release
    context: Context
    label: Literal["allow", "block"]


class BenchmarkDataset(Strict):
    cases: list[Case] = Field(min_length=20, max_length=20)
