"""One function to analyse a URL; used by the CLI, batch mode, evaluation and the web UI."""
from dataclasses import asdict

from analyzer.blacklist import Allowlist, Blacklist
from analyzer.heuristics import run_rules
from analyzer.heuristics.base import RuleResult
from analyzer.normalizer import normalize
from analyzer.scoring import MAX_SCORE, calculate_score, get_verdict

MODES = ("combined", "blacklist", "heuristics")


def _build_report(n, raw_url, score, results, decided_by, notes=None) -> dict:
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
        "decided_by": decided_by,                    # blacklist / allowlist / heuristics
        "reasons": [asdict(r) for r in triggered],   # only triggered rules, by weight
        "checks": [asdict(r) for r in results],      # every rule (for --verbose)
        "notes": notes or [],
    }


def analyze(
    raw_url: str,
    blacklist: Blacklist | None = None,
    allowlist: Allowlist | None = None,
    mode: str = "combined",
) -> dict:
    """Analyse one URL. Raises InvalidURLError if it cannot be parsed.

    With no blacklist/allowlist given, only the heuristics run.
    mode: "combined" (default), "blacklist" (blacklist only) or "heuristics" (rules only).
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}, got {mode!r}")

    n = normalize(raw_url)
    use_blacklist = mode in ("combined", "blacklist") and blacklist is not None
    use_heuristics = mode in ("combined", "heuristics")

    # 1. Blacklist: a match is an immediate High Risk verdict.
    if use_blacklist:
        match = blacklist.check(n)
        if match:
            hit = RuleResult(
                name="blacklist_match",
                triggered=True,
                weight=MAX_SCORE,
                explanation=(
                    f"Listed in the '{match.source}' blacklist "
                    f"(matched on {match.level}: {match.value})."
                ),
            )
            return _build_report(n, raw_url, MAX_SCORE, [hit], "blacklist")

    if not use_heuristics:
        return _build_report(n, raw_url, 0, [], "blacklist")

    # 2. Allowlist: trusted domains skip the heuristics (they cause false positives).
    if allowlist is not None and allowlist.contains(n):
        note = (f"'{n.registered_domain}' is on the allowlist, "
                "so the heuristic checks were skipped.")
        return _build_report(n, raw_url, 0, [], "allowlist", [note])

    # 3. Heuristics.
    results = run_rules(n)
    return _build_report(n, raw_url, calculate_score(results), results, "heuristics")