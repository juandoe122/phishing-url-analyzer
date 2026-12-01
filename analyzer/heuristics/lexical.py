from analyzer.normalizer import NormalizedURL

from .base import RuleResult

LONG_URL_THRESHOLD = 75
KEYWORDS = (
    "login", "signin", "verify", "secure", "update",
    "account", "banking", "confirm", "password", "wallet",
)


def long_url(n: NormalizedURL) -> RuleResult:
    length = len(n.url)
    triggered = length > LONG_URL_THRESHOLD
    return RuleResult(
        name="long_url",
        triggered=triggered,
        weight=10,
        explanation=(
            f"The URL is very long ({length} characters); phishing links often "
            "use long URLs to hide the real domain."
            if triggered else f"URL length is normal ({length} characters)."
        ),
    )


def at_symbol(n: NormalizedURL) -> RuleResult:
    triggered = n.username is not None
    return RuleResult(
        name="at_symbol",
        triggered=triggered,
        weight=25,
        explanation=(
            f"The URL contains '@': the text '{n.username}' is only user-info, "
            f"the browser actually opens '{n.host}'."
            if triggered else "No '@' trick in the URL."
        ),
    )


def suspicious_keywords(n: NormalizedURL) -> RuleResult:
    text = f"{n.host}{n.path}?{n.query}".lower()
    found = [k for k in KEYWORDS if k in text]
    triggered = len(found) >= 2     # one keyword alone is too common on legit sites
    return RuleResult(
        name="suspicious_keywords",
        triggered=triggered,
        weight=15,
        explanation=(
            f"Contains several sensitive keywords: {', '.join(found)}."
            if triggered else "No suspicious combination of sensitive keywords."
        ),
    )


def many_hyphens(n: NormalizedURL) -> RuleResult:
    count = 0 if n.is_ip else n.host.count("-")
    triggered = count >= 3
    return RuleResult(
        name="many_hyphens",
        triggered=triggered,
        weight=10,
        explanation=(
            f"The host contains {count} hyphens (e.g. secure-login-verify-...); "
            "a common pattern in made-up phishing domains."
            if triggered else "The number of hyphens in the host is normal."
        ),
    )