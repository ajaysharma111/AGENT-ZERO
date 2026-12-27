# AGENT ZERO: AI + Cybersecurity

**Tagline:** Your AI agent can think freely. It cannot act without permission.

**Problem:** Hidden instructions in documents can steer an AI agent into misusing its tools.

**Solution:** A gateway that checks every proposed tool call, withholds poisoned tool output, asks a human before sensitive actions and keeps a hash-chained audit log.

**Built with:** Python, FastAPI, Pydantic, HTML/CSS/JavaScript, Gemini or OpenAI tool calling.

**AI assistance:** Claude helped write and review code. (Add any other tools you used.)

**Limits:** Tools and attacks are simulated, detection is heuristic, audit is in memory, reviewers are not authenticated.

## Video script (under 3 minutes)
1. 0:00 The problem in two sentences.
2. 0:20 Attack lab, protection off: the fake key leaks.
3. 0:50 Same attack, protection on: every step blocked. Open the evidence.
4. 1:30 Request an email and approve it.
5. 2:00 Audit and policy tab: verified chain.
6. 2:20 Limits and next steps.
