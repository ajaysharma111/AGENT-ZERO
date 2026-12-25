"""In-memory audit event models."""

from datetime import datetime, timezone
from pydantic import BaseModel, Field


class AuditEvent(BaseModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    actor: str
    tool: str
    arguments: dict
    decision: str
    risk_score: int
    executed: bool
    reasons: list[str]
