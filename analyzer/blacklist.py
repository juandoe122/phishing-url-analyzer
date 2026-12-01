"""Step 5: local blacklist (SQLite) and allowlist."""
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from analyzer.normalizer import InvalidURLError, NormalizedURL, normalize

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_DB = DATA_DIR / "phishing.db"
DEFAULT_CUSTOM = DATA_DIR / "custom_blacklist.txt"
DEFAULT_ALLOWLIST = DATA_DIR / "allowlist.txt"
DEFAULT_TRANCO = DATA_DIR / "allowlist_tranco.txt"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
    kind     TEXT NOT NULL CHECK (kind IN ('url', 'domain')),
    value    TEXT NOT NULL,
    source   TEXT NOT NULL,
    added_at TEXT NOT NULL,
    PRIMARY KEY (kind, value)
)
"""


@dataclass
class BlacklistMatch:
    level: str      # "url" or "domain"
    value: str      # the entry that matched
    source: str     # "openphish", "phishtank", "custom", ...


def url_key(n: NormalizedURL) -> str:
    """URL without scheme and trailing slash, so http/https and '/x' vs '/x/' still match."""
    return n.url.split("://", 1)[1].rstrip("/")


def _clean_domain(text: str) -> str:
    d = text.strip().lower().rstrip(".")
    if not d or " " in d:
        return ""
    try:
        return d.encode("idna").decode("ascii")
    except UnicodeError:
        return ""


class Blacklist:
    def __init__(self, db_path=DEFAULT_DB):
        if str(db_path) != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.execute(_SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # ---------- writing ----------
    def _insert(self, kind: str, value: str, source: str) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO entries (kind, value, source, added_at) "
            "VALUES (?, ?, ?, ?)",
            (kind, value, source, datetime.now(timezone.utc).isoformat()),
        )

    def _add_line(self, line: str, source: str) -> bool:
        line = line.strip()
        if not line or line.startswith("#"):
            return False

        if "/" in line:                              # full URL
            try:
                n = normalize(line)
            except InvalidURLError:
                return False
            self._insert("url", url_key(n), source)
            # A URL reported at the site root means the whole host is bad.
            if n.path in ("", "/") and not n.query and not n.fragment:
                self._insert("domain", n.host, source)
            return True

        domain = _clean_domain(line)                 # bare domain
        if not domain:
            return False
        self._insert("domain", domain, source)
        return True

    def replace_source(self, source: str, lines) -> int:
        """Replace every entry of one source with new lines. Returns how many were added."""
        count = 0
        with self.conn:                              # one transaction
            self.conn.execute("DELETE FROM entries WHERE source = ?", (source,))
            for line in lines:
                if self._add_line(line, source):
                    count += 1
        return count

    def load_custom_file(self, path=DEFAULT_CUSTOM) -> int:
        p = Path(path)
        if not p.exists():
            return 0
        return self.replace_source("custom", p.read_text(encoding="utf-8").splitlines())

    # ---------- reading ----------
    def _lookup(self, kind: str, value: str) -> str | None:
        row = self.conn.execute(
            "SELECT source FROM entries WHERE kind = ? AND value = ?", (kind, value)
        ).fetchone()
        return row[0] if row else None

    def check(self, n: NormalizedURL) -> BlacklistMatch | None:
        """Exact URL first, then host / registered domain."""
        key = url_key(n)
        source = self._lookup("url", key)
        if source:
            return BlacklistMatch("url", key, source)

        for candidate in dict.fromkeys((n.host, n.registered_domain)):
            if candidate and (source := self._lookup("domain", candidate)):
                return BlacklistMatch("domain", candidate, source)
        return None

    def stats(self) -> dict[str, int]:
        rows = self.conn.execute(
            "SELECT source, COUNT(*) FROM entries GROUP BY source"
        ).fetchall()
        return dict(rows)


class Allowlist:
    def __init__(self, domains=()):
        self.domains = {d.strip().lower() for d in domains if d.strip()}

    @classmethod
    def from_file(cls, path, limit: int | None = None) -> "Allowlist":
        """Accepts 'domain' per line or Tranco-style 'rank,domain'. Missing file -> empty."""
        p = Path(path)
        if not p.exists():
            return cls()
        domains = []
        with p.open(encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                domains.append(line.split(",")[-1])
                if limit is not None and len(domains) >= limit:
                    break
        return cls(domains)

    @classmethod
    def load_default(cls) -> "Allowlist":
        domains = set()
        for path in (DEFAULT_ALLOWLIST, DEFAULT_TRANCO):
            domains |= cls.from_file(path).domains
        return cls(domains)

    def contains(self, n: NormalizedURL) -> bool:
        if n.is_ip:
            return False
        return n.registered_domain in self.domains or n.host in self.domains