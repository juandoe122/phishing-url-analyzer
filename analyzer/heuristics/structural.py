import re

from analyzer.normalizer import NormalizedURL

from .base import RuleResult

BRANDS = (
    "paypal", "google", "apple", "microsoft", "amazon", "facebook", "instagram",
    "netflix", "whatsapp", "linkedin", "twitter", "dropbox", "ebay", "github",
    "steam", "dhl", "fedex", "bca", "mandiri", "shopee", "tokopedia",
)

_EMBEDDED_URL = re.compile(r"https?://", re.IGNORECASE)


def no_https(n: NormalizedURL) -> RuleResult:
    # If the user typed no scheme, we added "http://" ourselves, so don't penalise it.
    triggered = n.had_scheme and n.scheme == "http"
    return RuleResult(
        name="no_https",
        triggered=triggered,
        weight=10,
        explanation=(
            "The URL uses plain HTTP without encryption."
            if triggered else "No scheme problem (HTTPS, or no scheme given)."
        ),
    )


def _tokens(text: str) -> set[str]:
    return {t for t in re.split(r"[.\-_]", text.lower()) if t}


def brand_impersonation(n: NormalizedURL) -> RuleResult:
    """A brand name appears in the subdomain/domain, but the real domain isn't theirs."""
    found: list[str] = []
    if not n.is_ip:
        tokens = _tokens(n.subdomain) | _tokens(n.domain)
        found = [b for b in BRANDS if b in tokens and n.domain.lower() != b]
    triggered = bool(found)
    return RuleResult(
        name="brand_impersonation",
        triggered=triggered,
        weight=25,
        explanation=(
            f"Contains the brand name '{found[0]}' but the actual domain is "
            f"'{n.registered_domain}', which does not belong to that brand."
            if triggered else "No brand impersonation detected."
        ),
    )


def non_standard_port(n: NormalizedURL) -> RuleResult:
    triggered = n.port is not None and n.port not in (80, 443)
    return RuleResult(
        name="non_standard_port",
        triggered=triggered,
        weight=10,
        explanation=(
            f"Uses a non-standard port ({n.port}); public websites normally use 80/443."
            if triggered else "Standard port or no port specified."
        ),
    )


def embedded_url(n: NormalizedURL) -> RuleResult:
    target = f"{n.path}?{n.query}#{n.fragment}"
    triggered = bool(_EMBEDDED_URL.search(target))
    return RuleResult(
        name="embedded_url",
        triggered=triggered,
        weight=10,
        explanation=(
            "Another URL is embedded in the path/query (a redirect pattern) "
            "often used to send victims elsewhere."
            if triggered else "No embedded URL."
        ),
    )