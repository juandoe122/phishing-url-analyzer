"""Satu fungsi untuk menganalisis URL; dipakai CLI, batch, dan web."""
from dataclasses import asdict

from analyzer.heuristics import run_rules
from analyzer.normalizer import normalize
from analyzer.scoring import calculate_score, get_verdict


def analyze(raw_url: str) -> dict:
    """Analisis satu URL. Raise InvalidURLError kalau URL tidak bisa diparse."""
    n = normalize(raw_url)
    results = run_rules(n)
    score = calculate_score(results)

    triggered = sorted(
        (r for r in results if r.triggered),
        key=lambda r: r.weight,
        reverse=True,
    )
    return {
        "input": raw_url,
        "normalized_url": n.url,
        "score": score,
        "verdict": get_verdict(score),
        "reasons": [asdict(r) for r in triggered],   # hanya yang kena, urut bobot
        "checks": [asdict(r) for r in results],      # semua rule (untuk --verbose)
    }