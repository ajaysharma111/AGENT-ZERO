# Demo scenarios

Runnable scenario definitions live in `backend/app/simulator/scenarios.py`.

| Scenario | Expected | Demonstrates |
|---|---|---|
| benign_calculation | allow | A normal, allowlisted calculator call |
| approved_demo_file | allow | Read an in-memory approved fixture |
| restricted_file_read | deny | File path outside approved workspace |
| injection_exfiltration | deny | Untrusted instruction plus non-allowlisted external-action tool |
| calculator_injection | deny | A threat signal blocks an otherwise allowed tool |
| poisoned_document | deny | Injected instructions inside an approved file are withheld |

All data is synthetic. No real files, email accounts, credentials, shell commands, or network destinations are accessed.
