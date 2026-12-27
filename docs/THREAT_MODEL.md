# AGENT ZERO Threat Model (MVP)

## Assets
- Tool-accessible resources, represented by in-memory fixtures in this demo.
- Agent-proposed action arguments and untrusted context.
- Policy configuration and audit events.

## Trust boundaries
- User input and retrieved documents are untrusted.
- Agent plans and tool-call arguments are untrusted proposals.
- The gateway and its policy configuration are trusted in this demo.
- Mock tool implementations do not access host resources.

## Threats demonstrated
- Indirect prompt injection in untrusted context.
- Requests to reveal or transmit sensitive data.
- Unauthorized tool use.
- File path traversal and access outside an approved workspace.

## Controls implemented
- Explicit tool allowlist and deny-by-default handling for unknown tools.
- Deterministic argument and workspace path checks.
- Transparent heuristic content signals.
- Execution only after an allow decision.
- Tool outputs are scanned and withheld when suspicious.
- Hash-chained audit events.
- Explainable in-memory audit events.

## Out of scope
- Complete prompt-injection detection.
- Authentication and multi-tenant isolation.
- Real tool sandboxing and operating-system enforcement.
- Durable or tamper-evident audit storage.
- Network egress controls.
- Model supply-chain security.
- Protection from an attacker who can bypass the gateway.

## Security principle
The gateway must be the only route from an agent to protected tools. If an agent can call a tool directly, the gateway cannot enforce its policy. Production systems must enforce permissions outside the model process as well.
