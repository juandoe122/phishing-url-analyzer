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
            f"Host berupa alamat IP ({n.host}), bukan nama domain; situs resmi "
            "hampir tidak pernah begini."
            if n.is_ip else "Host berupa nama domain."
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
            f"Subdomain berlapis ({len(labels)} level: '{n.subdomain}'); sering dipakai "
            "untuk menyembunyikan domain asli di ujung kanan."
            if triggered else "Jumlah subdomain wajar."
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
            f"TLD '.{tld}' murah/gratis dan sering disalahgunakan untuk kampanye phishing."
            if triggered else "TLD tidak termasuk daftar yang sering disalahgunakan."
        ),
    )


def punycode(n: NormalizedURL) -> RuleResult:
    return RuleResult(
        name="punycode",
        triggered=n.is_idn,
        weight=15,
        explanation=(
            f"Host memakai karakter internasional (punycode: {n.host}); bisa jadi "
            "serangan homograf yang meniru domain lain."
            if n.is_idn else "Host tidak memakai punycode."
        ),
    )


def url_shortener(n: NormalizedURL) -> RuleResult:
    triggered = n.registered_domain in SHORTENERS
    return RuleResult(
        name="url_shortener",
        triggered=triggered,
        weight=15,
        explanation=(
            f"URL memakai layanan pemendek ({n.registered_domain}); tujuan asli "
            "link tidak terlihat."
            if triggered else "Bukan URL pemendek."
        ),
    )