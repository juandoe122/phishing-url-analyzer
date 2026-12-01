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
            f"URL sangat panjang ({length} karakter); phishing sering memakai "
            "URL panjang untuk menyembunyikan domain asli."
            if triggered else f"Panjang URL wajar ({length} karakter)."
        ),
    )


def at_symbol(n: NormalizedURL) -> RuleResult:
    triggered = n.username is not None
    return RuleResult(
        name="at_symbol",
        triggered=triggered,
        weight=25,
        explanation=(
            f"URL memakai '@': teks '{n.username}' hanyalah user-info, "
            f"browser sebenarnya membuka '{n.host}'."
            if triggered else "Tidak ada trik '@' di URL."
        ),
    )


def suspicious_keywords(n: NormalizedURL) -> RuleResult:
    text = f"{n.host}{n.path}?{n.query}".lower()
    found = [k for k in KEYWORDS if k in text]
    triggered = len(found) >= 2     # satu keyword saja terlalu umum di situs legit
    return RuleResult(
        name="suspicious_keywords",
        triggered=triggered,
        weight=15,
        explanation=(
            f"Mengandung banyak kata sensitif: {', '.join(found)}."
            if triggered else "Tidak ada kombinasi kata sensitif yang mencurigakan."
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
            f"Host mengandung {count} tanda '-' (contoh: secure-login-verify-...); "
            "pola umum domain phishing buatan."
            if triggered else "Jumlah tanda '-' di host wajar."
        ),
    )