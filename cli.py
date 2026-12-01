"""CLI: python cli.py <url> [--json] [--verbose] [--mode MODE] [--no-lists]"""
import argparse
import sys

from analyzer.blacklist import Allowlist, Blacklist
from analyzer.engine import MODES, analyze
from analyzer.normalizer import InvalidURLError
from analyzer.reporter import to_json, to_text


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Phishing URL Risk Analyzer")
    parser.add_argument("url", help="the URL to analyse")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show every rule, including the ones that did not trigger")
    parser.add_argument("--mode", choices=MODES, default="combined",
                        help="combined (default), blacklist-only or heuristics-only")
    parser.add_argument("--no-lists", action="store_true",
                        help="ignore the blacklist and allowlist")
    args = parser.parse_args(argv)

    blacklist = allowlist = None
    if not args.no_lists:
        blacklist = Blacklist()
        blacklist.load_custom_file()
        allowlist = Allowlist.load_default()

    try:
        report = analyze(args.url, blacklist=blacklist, allowlist=allowlist, mode=args.mode)
    except InvalidURLError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    finally:
        if blacklist is not None:
            blacklist.close()

    print(to_json(report) if args.json else to_text(report, verbose=args.verbose))
    return 0


if __name__ == "__main__":
    sys.exit(main())