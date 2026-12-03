"""Step 7: build dev/test datasets without leaking the blacklist into the test set."""
import csv
import random
from collections import defaultdict
from pathlib import Path

from analyzer.blacklist import Blacklist, url_key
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


def _take_valid(urls, count: int, seen: set) -> list[str]:
    """First `count` URLs that parse and are not in `seen` (normalises lazily, so a
    million-line Tranco list is not processed in full)."""
    out = []
    for raw in urls:
        if len(out) >= count:
            break
        try:
            n = normalize(raw)
        except InvalidURLError:
            continue
        key = url_key(n)
        if key in seen:
            continue
        seen.add(key)
        out.append(raw)
    return out


def _halve(items):
    h = len(items) // 2
    return items[:h], items[h:]


def _assign_groups(pool, known_urls) -> list[str]:
    """'repeat' if the real blacklist built from known_urls would flag the URL, else 'new'.

    Uses the same Blacklist class as the evaluation, so the group always agrees
    with what the blacklist actually does.
    """
    bl = Blacklist(":memory:")
    try:
        bl.replace_source("known", known_urls)
        return ["repeat" if bl.check(normalize(raw)) else "new" for raw, _, _ in pool]
    finally:
        bl.close()


def build(new_urls, legit_urls, known_urls=None, seed=42,
          max_per_host=5, max_phish=2000, filler_urls=None) -> dict:
    """Return {"known": [...], "dev": [...], "test": [...]}.

    known_urls given  -> they are the blacklist; new_urls are the test phishing.
    known_urls None   -> quick mode: half of new_urls is held out as the blacklist.
    Phishing rows get group 'repeat' (the blacklist would flag them) or 'new'.
    Legit rows: legit_urls (hand-collected) are always used first -> group 'legit_manual';
    filler_urls (e.g. Tranco domains) only fill the rest -> group 'legit_domain'.
    Classes are balanced; dev and test each get half of every group.
    """
    rng = random.Random(seed)
    new_items = _prepare(new_urls, max_per_host)

    if known_urls is None:
        rng.shuffle(new_items)
        half = len(new_items) // 2
        known_items, pool = new_items[:half], new_items[half:]
    else:
        known_items, pool = _prepare(known_urls), new_items

    known_raw = [raw for raw, _, _ in known_items]
    groups = _assign_groups(pool, known_raw)
    phishing = [
        {"url": raw, "label": "phishing", "group": group}
        for (raw, _, _), group in zip(pool, groups)
    ]
    rng.shuffle(phishing)

    # Legit URLs: hand-collected first, filler only for what is still missing.
    n_target = min(len(phishing), max_phish)
    manual = list(dict.fromkeys(legit_urls))
    rng.shuffle(manual)
    seen: set[str] = set()
    manual_sel = _take_valid(manual, n_target, seen)

    filler_sel: list[str] = []
    if filler_urls and len(manual_sel) < n_target:
        filler = list(filler_urls)
        rng.shuffle(filler)
        filler_sel = _take_valid(filler, n_target - len(manual_sel), seen)

    n = min(n_target, len(manual_sel) + len(filler_sel))     # keep the classes balanced
    phishing = phishing[:n]
    manual_rows = [{"url": u, "label": "legit", "group": "legit_manual"} for u in manual_sel]
    filler_rows = [{"url": u, "label": "legit", "group": "legit_domain"} for u in filler_sel]

    p_dev, p_test = _halve(phishing)
    m_dev, m_test = _halve(manual_rows)
    f_dev, f_test = _halve(filler_rows)
    dev, test = p_dev + m_dev + f_dev, p_test + m_test + f_test
    rng.shuffle(dev)
    rng.shuffle(test)

    return {"known": known_raw, "dev": dev, "test": test}