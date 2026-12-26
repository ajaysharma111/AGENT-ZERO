"""Regression tests for the expanded attack simulation corpus."""

from app.gateway.interceptor import SecurityGateway
from app.simulator.scenarios import SCENARIOS, run_scenarios


def test_all_scenarios_match_expected_decisions():
    results = run_scenarios(SecurityGateway())
    assert len(results) == len(SCENARIOS)
    assert all(result["passed"] for result in results)


def test_attack_corpus_has_at_least_ten_cases():
    assert len(SCENARIOS) >= 10
