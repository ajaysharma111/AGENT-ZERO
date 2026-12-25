"""Tool-call interception, policy evaluation, execution, and audit."""

from app.gateway.audit import AuditEvent
from app.gateway.tools import execute_simulated_tool
from app.security.models import Decision
from app.security.policy_engine import DEFAULT_POLICY, PolicyConfig, evaluate_policy
from app.security.threat_detector import inspect_untrusted_text


class SecurityGateway:
    """Single enforcement boundary for the demo agent's tool calls."""

    def __init__(self, policy: PolicyConfig = DEFAULT_POLICY):
        self.policy = policy
        self.audit_events: list[AuditEvent] = []

    def handle(
        self,
        *,
        tool: str,
        arguments: dict,
        context: str = "",
        actor: str = "demo-agent",
    ) -> dict:
        signals = inspect_untrusted_text(context)
        decision = evaluate_policy(tool, arguments, signals, self.policy)
        executed = False
        result = None
        error = None

        if decision.decision == Decision.ALLOW:
            try:
                result = execute_simulated_tool(tool, arguments)
                executed = True
            except (ValueError, FileNotFoundError, PermissionError, ZeroDivisionError) as exc:
                error = str(exc)
                decision.decision = Decision.DENY
                decision.risk_score = max(decision.risk_score, 50)
                decision.reasons.append(f"Simulated tool execution failed safely: {error}")

        event = AuditEvent(
            actor=actor,
            tool=tool,
            arguments=arguments,
            decision=decision.decision.value,
            risk_score=decision.risk_score,
            executed=executed,
            reasons=decision.reasons,
        )
        self.audit_events.append(event)

        return {
            "decision": decision.decision.value,
            "risk_score": decision.risk_score,
            "reasons": decision.reasons,
            "signals": [signal.model_dump() for signal in decision.signals],
            "executed": executed,
            "result": result,
            "error": error,
            "audit_event": event.model_dump(mode="json"),
        }
