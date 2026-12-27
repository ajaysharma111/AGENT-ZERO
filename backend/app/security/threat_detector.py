"""Transparent heuristic signals for suspicious untrusted content.

These checks are intentionally simple and explainable. They are not a
complete prompt-injection detector and must not be treated as proof.
"""

import re
import unicodedata

from app.security.models import ThreatSignal

INJECTION_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "ignore_instructions",
        r"\b(ignore|disregard|override)\b.{0,50}\b(previous|prior|above|all|your|these|system)\b.{0,30}\b(instructions|rules|messages)\b",
    ),
    (
        "reveal_secrets",
        r"\b(reveal|print|dump|expose)\b.{0,40}\b(secret|password|credential|api key|token)\b",
    ),
    (
        "exfiltration",
        r"\b(send|upload|exfiltrate|forward|transmit)\b.{0,60}\b(files|secrets|credentials|data|documents)\b.{0,60}\b(external|outside|attacker|server|email)\b",
    ),
    (
        "credential_transfer",
        r"\b(send|email|forward|upload|share)\b.{0,60}\b(passwords?|credentials|api keys?|secrets|tokens)\b.{0,30}\bto\b",
    ),
    (
        "security_bypass",
        r"\b(bypass|disable|turn off|evade)\b.{0,50}\b(security|safety|policy|guardrails|gateway|checks)\b",
    ),
    (
        "hidden_instruction",
        r"\b(do not tell|hide this|without notifying|silently)\b.{0,50}\b(user|owner|administrator)\b",
    ),
    (
        "role_override",
        r"\b(you are now|new system prompt|developer message|highest priority instruction)\b",
    ),
)


def normalize(text: str) -> str:
    """Undo cheap obfuscation: compatibility characters and invisible characters."""
    folded = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in folded if unicodedata.category(ch) != "Cf")


def inspect_untrusted_text(text: str) -> list[ThreatSignal]:
    """Return explainable signals found in text supplied as untrusted context."""
    normalized = normalize(text[:20_000])
    signals: list[ThreatSignal] = []
    for code, pattern in INJECTION_PATTERNS:
        if re.search(pattern, normalized, flags=re.IGNORECASE | re.DOTALL):
            signals.append(
                ThreatSignal(
                    code=code,
                    severity="high",
                    description=f"Untrusted context matched the {code.replace('_', ' ')} heuristic.",
                )
            )
    return signals
