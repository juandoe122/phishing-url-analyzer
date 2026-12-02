"""CLI:
    python cli.py <url> [--json] [--verbose] [--mode MODE] [--no-lists]
    python cli.py --file urls.csv [-o results.csv] [--mode MODE] [--no-lists]
"""
import argparse
import sys
from pathlib import Path

from analyzer.batch import read_input, scan, summarize, write_results
from analyzer.blacklist import Allowlist, Blacklist
from analyzer.engine import MODES, analyze
from analyzer.normalizer import InvalidURLError
from analyzer.reporter import to_json, to_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Phishing URL Risk Analyzer")
    parser.add_argument("url", nargs="?", help="a single URL to analyse")
    parser.add_argument("--file", help="batch mode: a .txt (one URL per line) or "
                                      ".csv (with a 'url' column) file")
    parser.add_argument("-o", "--output", help="batch mode: results CSV "
                                               "(default: <input>_results.csv)")
    parser.add_argument("--json", action="store_true", help="single mode: print JSON")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="single mode: show every rule, including the ones that did not trigger")
    parser.add_argument("--mode", choices=MODES, default="combined",
                        help="combined (default), blacklist-only or heuristics-only")
    parser.add_argument("--no-lists", action="store_true",
                        help="ignore the blacklist and allowlist")
    return parser


def _progress(done: int, total: int) -> None:
    if done % 100 == 0 or done == total:
        print(f"\rScanned {done}/{total}", end="", file=sys.stderr, flush=True)
    if done == total:
        print(file=sys.stderr)


def _run_single(args, blacklist, allowlist) -> int:
    try:
        report = analyze(args.url, blacklist=blacklist, allowlist=allowlist, mode=args.mode)
    except InvalidURLError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    print(to_json(report) if args.json else to_text(report, verbose=args.verbose))
    return 0


def _run_batch(args, blacklist, allowlist) -> int:
    src = Path(args.file)
    if not src.exists():
        print(f"Error: file not found: {src}", file=sys.stderr)
        return 2

    out = Path(args.output) if args.output else src.with_name(f"{src.stem}_results.csv")
    if out.resolve() == src.resolve():
        print("Error: the output file must be different from the input file", file=sys.stderr)
        return 2

    items = read_input(src)
    if not items:
        print("Error: no URLs found in the input file", file=sys.stderr)
        return 2

    rows = scan(items, blacklist=blacklist, allowlist=allowlist,
                mode=args.mode, progress=_progress)
    write_results(rows, out)
    print(summarize(rows))
    print(f"Results written to {out}")
    return 0


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.url is not None and args.file:
        parser.error("give either a URL or --file, not both")
    if args.url is None and not args.file:
        parser.error("give a URL, or use --file for batch mode")
    if args.output and not args.file:
        parser.error("--output only works together with --file")

    blacklist = allowlist = None
    if not args.no_lists:
        blacklist = Blacklist()
        blacklist.load_custom_file()
        allowlist = Allowlist.load_default()

    try:
        if args.file:
            return _run_batch(args, blacklist, allowlist)
        return _run_single(args, blacklist, allowlist)
    finally:
        if blacklist is not None:
            blacklist.close()


if __name__ == "__main__":
    sys.exit(main())