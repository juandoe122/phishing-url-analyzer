"""Evaluate blacklist-only, heuristics-only and combined.

Usage:
    python evaluate.py --data data/dataset/dev.csv --known data/dataset/known_phish.txt
"""
import argparse
import csv
import sys
from pathlib import Path

from analyzer.blacklist import Blacklist
from analyzer.dataset import read_url_lines
from analyzer.evaluation import (
    POSITIVE, confusion_at, fpr_by_group, load_dataset, recall_by_group,
    rule_stats, score_items, sweep,
)
from analyzer.heuristics import ALL_RULES
from analyzer.scoring import SAFE_MAX

MODES = ("blacklist", "heuristics", "combined")
THRESHOLDS = tuple(range(10, 101, 10))

HEADER = (f"{'':<14}{'TP':>6}{'FP':>6}{'FN':>6}{'TN':>6}"
          f"{'Precision':>11}{'Recall':>9}{'F1':>7}{'FPR':>8}")


def _row(label: str, c) -> str:
    return (f"{label:<14}{c.tp:>6}{c.fp:>6}{c.fn:>6}{c.tn:>6}"
            f"{c.precision:>11.3f}{c.recall:>9.3f}{c.f1:>7.3f}{c.fpr:>8.3f}")


def _pct(num: int, den: int) -> str:
    return f"{num / den:6.1%}" if den else "   n/a"


def _print_errors(scored, threshold: int, limit: int) -> None:
    if limit <= 0:
        return
    fps = sorted((s for s in scored if s.label != POSITIVE and s.score >= threshold),
                 key=lambda s: -s.score)
    fns = sorted((s for s in scored if s.label == POSITIVE and s.score < threshold),
                 key=lambda s: s.score)
    print(f"\nHeuristics: false positives (legit flagged) - showing {min(limit, len(fps))} of {len(fps)}")
    for s in fps[:limit]:
        print(f"  [{s.score:>3}] {s.url}  <- {', '.join(s.rules)}")
    print(f"\nHeuristics: false negatives (phishing missed) - showing {min(limit, len(fns))} of {len(fns)}")
    for s in fns[:limit]:
        print(f"  [{s.score:>3}] {s.url}  <- {', '.join(s.rules) or '(no rule fired)'}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate the three detection modes")
    parser.add_argument("--data", required=True, help="dataset CSV (url,label[,group])")
    parser.add_argument("--known", required=True, help="URLs given to the blacklist, one per line")
    parser.add_argument("--threshold", type=int, default=SAFE_MAX + 1,
                        help="score >= threshold counts as 'phishing' (default: lowest Suspicious score)")
    parser.add_argument("--show-errors", type=int, default=5,
                        help="how many misclassified URLs to list (default 5)")
    parser.add_argument("--output", help="write per-URL scores to this CSV")
    args = parser.parse_args(argv)

    for p in (args.data, args.known):
        if not Path(p).exists():
            print(f"Error: file not found: {p}", file=sys.stderr)
            return 2
    try:
        items = load_dataset(args.data)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    if not items:
        print("Error: the dataset is empty", file=sys.stderr)
        return 2

    blacklist = Blacklist(":memory:")                 # NOT the real phishing.db
    blacklist.replace_source("known", read_url_lines(args.known))

    results, skipped = {}, 0
    for mode in MODES:
        results[mode], skipped = score_items(items, mode, blacklist)
    blacklist.close()

    t = args.threshold
    combined = results["combined"]
    n_phish = sum(1 for s in combined if s.label == POSITIVE)
    print(f"Dataset: {len(combined)} URLs ({n_phish} phishing, {len(combined) - n_phish} legit), "
          f"{skipped} skipped as invalid")
    print(f"Threshold: score >= {t} counts as phishing\n")

    print(HEADER)
    for mode in MODES:
        print(_row(mode, confusion_at(results[mode], t)))

    print("\nPhishing recall by group:")
    for mode in MODES:
        groups = recall_by_group(results[mode], t)
        text = ", ".join(f"{g} {hit}/{tot} ({_pct(hit, tot).strip()})"
                         for g, (hit, tot) in sorted(groups.items()))
        print(f"  {mode:<12}{text}")
    print("\nFalse-positive rate by legit group:")
    for mode in MODES:
        groups = fpr_by_group(results[mode], t)
        text = ", ".join(f"{g} {hit}/{tot} ({_pct(hit, tot).strip()})"
                         for g, (hit, tot) in sorted(groups.items()))
        print(f"  {mode:<12}{text}")
    for mode in ("heuristics", "combined"):
        print(f"\nThreshold sweep - {mode}")
        print(HEADER)
        for th, c in sweep(results[mode], THRESHOLDS).items():
            print(_row(f">= {th}", c))

    stats = rule_stats(results["heuristics"], [r.__name__ for r in ALL_RULES])
    n_legit = len(combined) - n_phish
    print("\nRule hit rates (heuristics mode)")
    print(f"{'rule':<22}{'phishing':>18}{'legit':>18}")
    for name, s in sorted(stats.items(), key=lambda kv: -kv[1]["phishing"]):
        print(f"{name:<22}{s['phishing']:>6}/{n_phish:<4} {_pct(s['phishing'], n_phish)}"
              f"{s['legit']:>6}/{n_legit:<4} {_pct(s['legit'], n_legit)}")

    _print_errors(results["heuristics"], t, args.show_errors)

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(["url", "label", "group", "score_blacklist",
                        "score_heuristics", "score_combined", "rules_heuristics"])
            for b, h, c in zip(results["blacklist"], results["heuristics"], results["combined"]):
                w.writerow([c.url, c.label, c.group, b.score, h.score, c.score,
                            ";".join(h.rules)])
        print(f"\nPer-URL scores written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())