from analyzer.normalizer import NormalizedURL

from .base import RuleResult
from .host import ip_host, many_subdomains, punycode, suspicious_tld, url_shortener
from .lexical import at_symbol, long_url, many_hyphens, suspicious_keywords
from .structural import brand_impersonation, embedded_url, no_https, non_standard_port

ALL_RULES = [
    # lexical
    long_url, at_symbol, suspicious_keywords, many_hyphens,
    # host
    ip_host, many_subdomains, suspicious_tld, punycode, url_shortener,
    # struktural
    no_https, brand_impersonation, non_standard_port, embedded_url,
]


def run_rules(n: NormalizedURL) -> list[RuleResult]:
    """Jalankan semua rule dan kumpulkan hasilnya (triggered maupun tidak)."""
    return [rule(n) for rule in ALL_RULES]