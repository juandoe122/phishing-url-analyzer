"""CLI: python cli.py <url> [--json] [--verbose]"""
import argparse
import sys

from analyzer.engine import analyze
from analyzer.normalizer import InvalidURLError
from analyzer.reporter import to_json, to_text


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Phishing URL Risk Analyzer")
    parser.add_argument("url", help="URL yang mau dianalisis")
    parser.add_argument("--json", action="store_true", help="output dalam format JSON")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="tampilkan semua rule, termasuk yang tidak kena")
    args = parser.parse_args(argv)

    try:
        report = analyze(args.url)
    except InvalidURLError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2

    print(to_json(report) if args.json else to_text(report, verbose=args.verbose))
    return 0


if __name__ == "__main__":
    sys.exit(main())