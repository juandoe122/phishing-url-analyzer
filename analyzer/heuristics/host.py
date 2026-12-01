from analyzer.normalizer import NormalizedURL

from .base import RuleResult

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click",
    "zip", "work", "support", "rest", "icu", "buzz",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
    "ow.ly", "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at",
}


def ip_host(n: NormalizedURL) -> RuleResult:
    return RuleResult(
        name="ip_host",
        triggered=n.is_ip,
        weight=25,
        explanation=(
            f"The host is an IP address ({n.host}) instead of a domain name; "
            "legitimate sites almost never do this."
            if n.is_ip else "The host is a domain name."
        ),
    )


def many_subdomains(n: NormalizedURL) -> RuleResult:
    labels = n.subdomain.split(".") if n.subdomain else []
    triggered = len(labels) >= 3
    return RuleResult(
        name="many_subdomains",
        triggered=triggered,
        weight=15,
        explanation=(
            f"Deeply nested subdomains ({len(labels)} levels: '{n.subdomain}'); "
            "often used to push the real domain out of sight."
            if triggered else "The number of subdomains is normal."
        ),
    )


def suspicious_tld(n: NormalizedURL) -> RuleResult:
    tld = n.suffix.split(".")[-1] if n.suffix else ""
    triggered = tld in SUSPICIOUS_TLDS
    return RuleResult(
        name="suspicious_tld",
        triggered=triggered,
        weight=10,
        explanation=(
            f"The TLD '.{tld}' is cheap or free and frequently abused in phishing campaigns."
            if triggered else "The TLD is not on the list of commonly abused TLDs."
        ),
    )


def punycode(n: NormalizedURL) -> RuleResult:
    return RuleResult(
        name="punycode",
        triggered=n.is_idn,
        weight=15,
        explanation=(
            f"The host uses international characters (punycode: {n.host}); this "
            "may be a homograph attack imitating another domain."
            if n.is_idn else "The host does not use punycode."
        ),
    )


def url_shortener(n: NormalizedURL) -> RuleResult:
    triggered = n.registered_domain in SHORTENERS
    return RuleResult(
        name="url_shortener",
        triggered=triggered,
        weight=15,
        explanation=(
            f"The URL uses a link shortener ({n.registered_domain}); the real "
            "destination is hidden."
            if triggered else "Not a shortened URL."
        ),
    )