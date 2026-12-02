"""Step 7: build dev/test datasets without leaking the blacklist into the test set."""
import csv
import random
from collections import defaultdict
from pathlib import Path

from analyzer.blacklist import url_key
from analyzer.normalizer import InvalidURLError, normalize


def read_url_lines(path) -> list[str]:
    lines = Path(path).read_text(encoding="utf-8-sig").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


def read_tranco_domains(path, min_rank: int = 10_001) -> list[str]:
    """Domains from a Tranco 'rank,domain' CSV, skipping the top ranks (the allowlist)."""
    domains = []
    with Path(path).open(encoding="utf-8-sig", newline="") as f:
        for row in csv.reader(f):
            if len(row) < 2:
                continue
            try:
                rank = int(row[0])
            except ValueError:
                continue
            if rank >= min_rank:
                domains.append(row[1].strip().lower())
    return domains


def _prepare(urls, max_per_host=None):
    """Drop invalid and duplicate URLs; optionally cap URLs per host. -> [(raw, key, host)]"""
    seen, per_host, out = set(), defaultdict(int), []
    for raw in urls:
        try:
            n = normalize(raw)
        except InvalidURLError:
            continue
        key = url_key(n)
        if key in seen:
            continue
        if max_per_host is not None and per_host[n.host] >= max_per_host:
            continue
        seen.add(key)
        per_host[n.host] += 1
        out.append((raw, key, n.host))
    return out


def _halve(items):
    h = len(items) // 2
    return items[:h], items[h:]


def build(new_urls, legit_urls, known_urls=None, seed=42,
          max_per_host=5, max_phish=2000) -> dict:
    """Return {"known": [...], "dev": [...], "test": [...]}.

    known_urls given  -> they are the blacklist; new_urls are the test phishing.
    known_urls None   -> quick mode: half of new_urls is held out as the blacklist.
    Phishing rows get group 'repeat' (URL or host already known) or 'new'.
    Classes are balanced; dev and test each get half of every class.
    """
    rng = random.Random(seed)
    new_items = _prepare(new_urls, max_per_host)

    if known_urls is None:
        rng.shuffle(new_items)
        half = len(new_items) // 2
        known_items, pool = new_items[:half], new_items[half:]
    else:
        known_items, pool = _prepare(known_urls), new_items

    known_keys = {key for _, key, _ in known_items}
    known_hosts = {host for _, _, host in known_items}

    phishing = []
    for raw, key, host in pool:
        group = "repeat" if key in known_keys or host in known_hosts else "new"
        phishing.append({"url": raw, "label": "phishing", "group": group})
    rng.shuffle(phishing)

    legit_pool = list(dict.fromkeys(legit_urls))
    rng.shuffle(legit_pool)

    n = min(len(phishing), len(legit_pool), max_phish)
    phishing = phishing[:n]
    legit = [{"url": u, "label": "legit", "group": "legit"} for u in legit_pool[:n]]

    p_dev, p_test = _halve(phishing)
    l_dev, l_test = _halve(legit)
    dev, test = p_dev + l_dev, p_test + l_test
    rng.shuffle(dev)
    rng.shuffle(test)

    return {"known": [raw for raw, _, _ in known_items], "dev": dev, "test": test}