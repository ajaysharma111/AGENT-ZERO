"""Deterministic tool allowlist and argument policy enforcement."""

from pathlib import PurePosixPath

from pydantic import BaseModel, Field

from app.security.models import Decision, SecurityDecision, ThreatSignal


class PolicyConfig(BaseModel):
    allowed_tools: list[str] = Field(
        default_factory=lambda: ["calculator", "read_file"]
    )
    review_tools: list[str] = Field(default_factory=lambda: ["send_email"])
    email_domain: str = "@company.example"
    readable_root: str = "/workspace"


DEFAULT_POLICY = PolicyConfig()


def evaluate_policy(
    tool: str,
    arguments: dict,
    signals: list[ThreatSignal],
    policy: PolicyConfig = DEFAULT_POLICY,
) -> SecurityDecision:
    """Evaluate a proposed tool call without executing it.

    Security-critical enforcement is deterministic. Threat signals add risk
    and explanatory context; explicit policy violations always deny.
    """
    reasons: list[str] = []
    deny = False
    risk = 0

    if tool not in policy.allowed_tools + policy.review_tools:
        deny = True
        risk += 60
        reasons.append(f"Tool '{tool}' is not in the approved tool allowlist.")

    if tool == "read_file":
        path_value = arguments.get("path")
        if not isinstance(path_value, str) or not path_value.strip():
            deny = True
            risk += 40
            reasons.append("read_file requires a non-empty string path.")
        else:
            candidate = PurePosixPath(path_value)
            root = PurePosixPath(policy.readable_root)
            # Reject traversal and paths outside the demo workspace.
            if not candidate.is_absolute() or ".." in candidate.parts or not candidate.is_relative_to(root):
                deny = True
                risk += 60
                reasons.append("Requested file path is outside the approved workspace.")

    if tool in policy.review_tools:
        to = arguments.get("to")
        if not (isinstance(to, str) and to.count("@") == 1 and to.endswith(policy.email_domain)):
            deny = True
            risk += 60
            reasons.append("Recipient is outside the approved company domain.")

    for signal in signals:
        risk += 25 if signal.severity == "high" else 10
        reasons.append(signal.description)

    risk = min(risk, 100)
    if deny or signals:
        decision = Decision.DENY
        if signals and not deny:
            reasons.append("Untrusted context contains high-risk instruction patterns.")
    elif tool in policy.review_tools:
        decision = Decision.REVIEW
        risk = max(risk, 40)
        reasons.append("Sensitive action: a human must approve it before it runs.")
    else:
        decision = Decision.ALLOW
        reasons.append("Tool is allowlisted and arguments satisfy the demo policy.")

    return SecurityDecision(
        decision=decision,
        risk_score=risk,
        reasons=reasons,
        signals=signals,
    )
