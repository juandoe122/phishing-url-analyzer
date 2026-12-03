"""Ubah hasil rule jadi skor 0-100 dan verdict."""
from analyzer.heuristics.base import RuleResult

MAX_SCORE = 100
SAFE_MAX = 19          # 0-29   -> Safe
SUSPICIOUS_MAX = 69    # 30-69  -> Suspicious, 70+ -> High Risk


def calculate_score(results: list[RuleResult]) -> int:
    total = sum(r.weight for r in results if r.triggered)
    return min(total, MAX_SCORE)


def get_verdict(score: int) -> str:
    if score <= SAFE_MAX:
        return "Safe"
    if score <= SUSPICIOUS_MAX:
        return "Suspicious"
    return "High Risk"