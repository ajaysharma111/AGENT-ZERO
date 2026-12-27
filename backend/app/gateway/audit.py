"""In-memory, hash-chained audit log."""

import hashlib
import json
from collections import deque
from datetime import datetime, timezone
from threading import Lock

from pydantic import BaseModel, Field

GENESIS = "0" * 64


class AuditEvent(BaseModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    actor: str
    tool: str
    arguments: dict
    decision: str
    risk_score: int
    executed: bool
    reasons: list[str]
    previous_hash: str = GENESIS
    hash: str = ""

    def digest(self) -> str:
        body = self.model_dump(mode="json", exclude={"hash"})
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class AuditLog:
    """Bounded log where each event commits to the one before it.

    This exposes edits, reordering and removal from the middle. It cannot stop
    someone who can rewrite the whole process memory or recompute the chain.
    """

    def __init__(self, max_events: int = 1000):
        self._events: deque[AuditEvent] = deque(maxlen=max_events)
        self._last_hash = GENESIS
        self._lock = Lock()

    def append(self, event: AuditEvent) -> AuditEvent:
        if len(json.dumps(event.arguments, default=str)) > 2000:
            event.arguments = {"truncated": json.dumps(event.arguments, default=str)[:2000]}
        with self._lock:
            event.previous_hash = self._last_hash
            event.hash = self._last_hash = event.digest()
            self._events.append(event)
        return event

    def recent(self, limit: int) -> list[AuditEvent]:
        with self._lock:
            return list(self._events)[-limit:]

    def verify(self) -> bool:
        with self._lock:
            events = list(self._events)
            last = self._last_hash
        if not events:
            return last == GENESIS
        previous = events[0].previous_hash
        for event in events:
            if event.previous_hash != previous or event.hash != event.digest():
                return False
            previous = event.hash
        return previous == last

    def __len__(self) -> int:
        return len(self._events)

    def __getitem__(self, index: int) -> AuditEvent:
        return self._events[index]
