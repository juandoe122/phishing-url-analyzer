"""Step 6: batch scanning of many URLs from a file."""
import csv
from collections import Counter
from pathlib import Path

from analyzer.engine import analyze
from analyzer.normalizer import InvalidURLError

OUTPUT_FIELDS = [
    "url", "normalized_url", "score", "verdict",
    "decided_by", "triggered_rules", "error",
]


def read_input(path) -> list[dict]:
    """Read URLs from a .txt (one per line) or .csv file.

    CSV: uses the 'url' column if there is a header with that name (and an optional
    'label' column); otherwise the first column. 'utf-8-sig' strips the BOM that
    Excel adds on Windows.
    """
    p = Path(path)
    with p.open(encoding="utf-8-sig", newline="") as f:
        if p.suffix.lower() == ".csv":
            return _read_csv(f)
        return _read_lines(f)


def _read_lines(f) -> list[dict]:
    items = []
    for line in f:
        line = line.strip()
        if line and not line.startswith("#"):
            items.append({"url": line})
    return items


def _read_csv(f) -> list[dict]:
    rows = [r for r in csv.reader(f) if any(c.strip() for c in r)]
    if not rows:
        return []

    header = [c.strip().lower() for c in rows[0]]
    if "url" in header:
        url_i = header.index("url")
        label_i = header.index("label") if "label" in header else None
        data = rows[1:]
    else:                                   # no header: first column is the URL
        url_i, label_i, data = 0, None, rows

    items = []
    for r in data:
        if url_i >= len(r):
            continue
        url = r[url_i].strip()
        if not url or url.startswith("#"):
            continue
        item = {"url": url}
        if label_i is not None and label_i < len(r):
            item["label"] = r[label_i].strip()
        items.append(item)
    return items


def scan(items, blacklist=None, allowlist=None, mode="combined", progress=None) -> list[dict]:
    """Run analyze() on every item. An invalid URL becomes a row with an error, not a crash."""
    rows = []
    total = len(items)
    for i, item in enumerate(items, 1):
        row = {k: "" for k in OUTPUT_FIELDS}
        row["url"] = item["url"]
        if "label" in item:
            row["label"] = item["label"]

        try:
            report = analyze(item["url"], blacklist=blacklist, allowlist=allowlist, mode=mode)
        except InvalidURLError as e:
            row["error"] = str(e)
        else:
            row.update(
                normalized_url=report["normalized_url"],
                score=report["score"],
                verdict=report["verdict"],
                decided_by=report["decided_by"],
                triggered_rules=";".join(r["name"] for r in report["reasons"]),
            )
        rows.append(row)

        if progress:
            progress(i, total)
    return rows


def write_results(rows, path) -> None:
    fields = list(OUTPUT_FIELDS)
    if any("label" in r for r in rows):
        fields.insert(1, "label")

    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8-sig", newline="") as f:   # opens cleanly in Excel
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore", restval="")
        writer.writeheader()
        writer.writerows(rows)


def summarize(rows) -> str:
    counts = Counter(r["verdict"] or "Error" for r in rows)
    parts = [f"{k} {counts[k]}" for k in ("Safe", "Suspicious", "High Risk")]
    if counts["Error"]:
        parts.append(f"Error {counts['Error']}")
    return f"Scanned {len(rows)} URLs: " + ", ".join(parts)