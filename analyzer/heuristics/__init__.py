from analyzer.normalizer import NormalizedURL

from .base import RuleResult
from .host import ip_host
from .lexical import at_symbol, long_url, suspicious_keywords
from .structural import no_https

ALL_RULES = [long_url, at_symbol, suspicious_keywords, ip_host, no_https]


def run_rules(n: NormalizedURL) -> list[RuleResult]:
    """Jalankan semua rule dan kumpulkan hasilnya (triggered maupun tidak)."""
    return [rule(n) for rule in ALL_RULES]