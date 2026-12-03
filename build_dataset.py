"""Build the evaluation dataset.

1. Download feed snapshots (do it twice, at least a day apart):
     python build_dataset.py --download data/feeds/openphish_day0.txt
2. Build (temporal, recommended):
     python build_dataset.py --known data/feeds/openphish_day0.txt \\
         --new data/feeds/openphish_day2.txt --tranco data/top-1m.csv \\
         --legit-urls data/legit_urls.txt
   Quick version (one feed, random split): leave out --known.
"""
import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

from analyzer.dataset import build, read_tranco_domains, read_url_lines
from analyzer.feeds import OPENPHISH_UA, OPENPHISH_URL, fetch_text, parse_openphish


def _download(path: str) -> None:
    urls = parse_openphish(fetch_text(OPENPHISH_URL, OPENPHISH_UA))
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(urls) + "\n", encoding="utf-8")
    print(f"Saved {len(urls)} URLs to {p}")


def _write_csv(path: Path, rows) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["url", "label", "group"])
        writer.writeheader()
        writer.writerows(rows)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build the dev/test evaluation dataset")
    parser.add_argument("--download", metavar="PATH", help="download the OpenPhish feed to PATH and exit")
    parser.add_argument("--new", help="feed with the phishing URLs used for testing")
    parser.add_argument("--known", help="older feed given to the blacklist (omit for quick mode)")
    parser.add_argument("--legit-urls", help="hand-collected legit URLs, one per line (always included first)")
    parser.add_argument("--tranco", help="Tranco CSV (rank,domain); fills the legit class up to the phishing count")
    parser.add_argument("--out", default="data/dataset")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-per-host", type=int, default=5,
                        help="keep at most N phishing URLs per host (default 5)")
    parser.add_argument("--max-phish", type=int, default=2000)
    args = parser.parse_args(argv)

    if args.download:
        try:
            _download(args.download)
        except Exception as e:
            print(f"Download failed: {e}", file=sys.stderr)
            return 1
        return 0

    if not args.new:
        parser.error("--new is required (or use --download)")
    if not args.tranco and not args.legit_urls:
        parser.error("give --legit-urls and/or --tranco")

    manual = read_url_lines(args.legit_urls) if args.legit_urls else []
    filler = [f"https://{d}/" for d in read_tranco_domains(args.tranco)] if args.tranco else []

    ds = build(
        read_url_lines(args.new), manual,
        known_urls=read_url_lines(args.known) if args.known else None,
        seed=args.seed, max_per_host=args.max_per_host, max_phish=args.max_phish,
        filler_urls=filler,
    )

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "known_phish.txt").write_text("\n".join(ds["known"]) + "\n", encoding="utf-8")
    _write_csv(out / "dev.csv", ds["dev"])
    _write_csv(out / "test.csv", ds["test"])

    print(f"known_phish.txt: {len(ds['known'])} URLs (the blacklist)")
    for name in ("dev", "test"):
        counts = Counter(r["group"] for r in ds[name])
        print(f"{name}.csv: {len(ds[name])} rows  {dict(counts)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())