from analyzer.heuristics.base import RuleResult
from analyzer.scoring import calculate_score, get_verdict


def _r(weight, triggered=True):
    return RuleResult(name="x", triggered=triggered, weight=weight, explanation="")


def test_empty_results_score_zero():
    assert calculate_score([]) == 0


def test_only_triggered_rules_counted():
    assert calculate_score([_r(10), _r(25, triggered=False), _r(15)]) == 25


def test_score_capped_at_100():
    assert calculate_score([_r(60), _r(60)]) == 100


def test_verdict_boundaries():
    assert get_verdict(0) == "Safe"
    assert get_verdict(29) == "Safe"
    assert get_verdict(30) == "Suspicious"
    assert get_verdict(69) == "Suspicious"
    assert get_verdict(70) == "High Risk"
    assert get_verdict(100) == "High Risk"