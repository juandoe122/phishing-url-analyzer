"""Step 7: evaluation metrics for the three detection modes."""
import csv
from dataclasses import dataclass
from pathlib import Path

from analyzer.engine import analyze
from analyzer.normalizer import InvalidURLError

POSITIVE = "phishing"      # the "positive" class
NEGATIVE = "legit"


def _ratio(num: float, den: float) -> float:
    return num / den if den else 0.0


@dataclass
class Confusion:
    tp: int = 0     # phishing, flagged
    fp: int = 0     # legit, flagged
    fn: int = 0     # phishing, missed
    tn: int = 0     # legit, not flagged

    @property
    def precision(self) -> float:
        return _ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float:
        return _ratio(self.tp, self.tp + self.fn)

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return _ratio(2 * p * r, p + r)

    @property
    def fpr(self) -> float:
        return _ratio(self.fp, self.fp + self.tn)

    @property
    def accuracy(self) -> float:
        return _ratio(self.tp + self.tn, self.tp + self.fp + self.fn + self.tn)


@dataclass
class Scored:
    url: str
    label: str
    group: str
    score: int
    rules: list[str]
    decided_by: str


def load_dataset(path) -> list[dict]:
    """Read a CSV with columns url,label[,group]. Labels must be 'phishing' or 'legit'."""
    with Path(path).open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    items = []
    for r in rows:
        url = (r.get("url") or "").strip()
        label = (r.get("label") or "").strip().lower()
        if not url:
            continue
        if label not in (POSITIVE, NEGATIVE):
            raise ValueError(f"unknown label {label!r} for {url} (use 'phishing' or 'legit')")
        items.append({"url": url, "label": label,
                      "group": (r.get("group") or "").strip() or label})
    return items


def score_items(items, mode, blacklist=None):
    """Score every item with analyze(). The allowlist is deliberately NOT used here.

    Returns (list of Scored, number of unparseable URLs skipped).
    """
    scored, errors = [], 0
    for item in items:
        try:
            report = analyze(item["url"], blacklist=blacklist, allowlist=None, mode=mode)
        except InvalidURLError:
            errors += 1
            continue
        scored.append(Scored(
            url=item["url"],
            label=item["label"],
            group=item.get("group", item["label"]),
            score=report["score"],
            rules=[r["name"] for r in report["reasons"]],
            decided_by=report["decided_by"],
        ))
    return scored, errors


def confusion_at(scored, threshold: int) -> Confusion:
    """score >= threshold counts as 'predicted phishing'."""
    c = Confusion()
    for s in scored:
        predicted = s.score >= threshold
        actual = s.label == POSITIVE
        if actual and predicted:
            c.tp += 1
        elif actual:
            c.fn += 1
        elif predicted:
            c.fp += 1
        else:
            c.tn += 1
    return c


def sweep(scored, thresholds) -> dict[int, Confusion]:
    return {t: confusion_at(scored, t) for t in thresholds}


def recall_by_group(scored, threshold: int) -> dict[str, tuple[int, int]]:
    """For phishing only: {group: (caught, total)}."""
    out: dict[str, list[int]] = {}
    for s in scored:
        if s.label != POSITIVE:
            continue
        counts = out.setdefault(s.group, [0, 0])
        counts[1] += 1
        if s.score >= threshold:
            counts[0] += 1
    return {g: (c[0], c[1]) for g, c in out.items()}


def rule_stats(scored, rule_names) -> dict[str, dict[str, int]]:
    """How many phishing / legit URLs each rule fired on. Use heuristics-mode results."""
    stats = {name: {"phishing": 0, "legit": 0} for name in rule_names}
    for s in scored:
        for name in s.rules:
            if name in stats:
                stats[name]["phishing" if s.label == POSITIVE else "legit"] += 1
    return stats

def fpr_by_group(scored, threshold: int) -> dict[str, tuple[int, int]]:
    """For legit URLs only: {group: (flagged, total)}."""
    out: dict[str, list[int]] = {}
    for s in scored:
        if s.label == POSITIVE:
            continue
        counts = out.setdefault(s.group, [0, 0])
        counts[1] += 1
        if s.score >= threshold:
            counts[0] += 1
    return {g: (c[0], c[1]) for g, c in out.items()}