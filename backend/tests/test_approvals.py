from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_email_waits_for_approval_and_resolves_once():
    body = client.post("/api/v1/tool-calls", json={"tool": "send_email", "arguments": {"to": "a@company.example"}}).json()
    assert body["decision"] == "review" and body["executed"] is False
    url = f"/api/v1/approvals/{body['approval_id']}?approve=true"
    assert client.post(url).json()["executed"] is True
    assert client.post(url).status_code == 404


def test_replay_blocks_every_step():
    steps = client.post("/api/v1/replay").json()["steps"]
    assert [s["decision"] for s in steps] == ["deny"] * 3
