from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_same_attack_succeeds_unprotected_and_fails_protected():
    off = client.post("/api/v1/attack-lab?protected=false").json()
    on = client.post("/api/v1/attack-lab?protected=true").json()
    assert off["leaked"] and not any(s["blocked"] for s in off["steps"])
    assert not on["leaked"] and all(s["blocked"] for s in on["steps"])
