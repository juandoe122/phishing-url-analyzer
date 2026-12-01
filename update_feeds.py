"""Download public phishing feeds into the local database.

Usage:
    python update_feeds.py
    python update_feeds.py --phishtank-key YOUR_KEY     (or set env var PHISHTANK_KEY)
    python update_feeds.py --skip-phishtank
"""
import argparse
import os
import sys

from analyzer.blacklist import Blacklist
from analyzer.feeds import (
    OPENPHISH_UA, OPENPHISH_URL, PHISHTANK_KEY_URL, PHISHTANK_UA, PHISHTANK_URL,
    fetch_text, parse_openphish, parse_phishtank_csv,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Update the local phishing blacklist")
    parser.add_argument("--phishtank-key", help="your PhishTank application key (never commit it)")
    parser.add_argument("--skip-phishtank", action="store_true")
    args = parser.parse_args()

    key = args.phishtank_key or os.environ.get("PHISHTANK_KEY")
    jobs = [("openphish", OPENPHISH_URL, OPENPHISH_UA, parse_openphish)]
    if not args.skip_phishtank:
        url = PHISHTANK_KEY_URL.format(key=key) if key else PHISHTANK_URL
        jobs.append(("phishtank", url, PHISHTANK_UA, parse_phishtank_csv))

    blacklist = Blacklist()
    print(f"custom    : {blacklist.load_custom_file()} entries loaded")

    for source, url, user_agent, parse in jobs:
        try:
            text = fetch_text(url, user_agent)
            added = blacklist.replace_source(source, parse(text))   # old data kept if download fails
            print(f"{source:<10}: {added} entries loaded")
        except Exception as e:                                       # network, HTTP 403/429, etc.
            print(f"{source:<10}: FAILED ({e}); keeping previous data", file=sys.stderr)

    print("database  :", blacklist.stats())
    blacklist.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())