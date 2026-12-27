"""Shared security decision models."""

from enum import Enum
from pydantic import BaseModel, Field


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REVIEW = "review"


class ThreatSignal(BaseModel):
    code: str
    severity: str
    description: str


class SecurityDecision(BaseModel):
    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    reasons: list[str] = Field(default_factory=list)
    signals: list[ThreatSignal] = Field(default_factory=list)
