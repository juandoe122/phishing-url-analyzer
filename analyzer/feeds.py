"""Downloading and parsing public phishing feeds."""
import csv
import io
import urllib.request

OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.csv"
PHISHTANK_KEY_URL = "https://data.phishtank.com/data/{key}/online-valid.csv"

OPENPHISH_UA = "phishing-url-analyzer/1.0 (university project)"
PHISHTANK_UA = "phishtank/phishing-url-analyzer"


def fetch_text(url: str, user_agent: str, timeout: int = 120) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": user_agent})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def parse_openphish(text: str) -> list[str]:
    return [
        line.strip() for line in text.splitlines()
        if line.strip().lower().startswith(("http://", "https://"))
    ]


def parse_phishtank_csv(text: str) -> list[str]:
    reader = csv.DictReader(io.StringIO(text))
    return [row["url"].strip() for row in reader if row.get("url")]