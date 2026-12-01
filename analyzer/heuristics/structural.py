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
    # Kalau user tidak menulis scheme, kita tidak tahu niat aslinya -> jangan dihukum.
    triggered = n.had_scheme and n.scheme == "http"
    return RuleResult(
        name="no_https",
        triggered=triggered,
        weight=10,
        explanation=(
            "URL memakai HTTP tanpa enkripsi."
            if triggered else "Tidak ada masalah pada skema (HTTPS atau tidak ditulis)."
        ),
    )


def _tokens(text: str) -> set[str]:
    return {t for t in re.split(r"[.\-_]", text.lower()) if t}


def brand_impersonation(n: NormalizedURL) -> RuleResult:
    """Nama brand muncul di subdomain/domain, tapi domain aslinya bukan brand itu."""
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
            f"Mengandung nama brand '{found[0]}' tetapi domain aslinya "
            f"'{n.registered_domain}', bukan milik brand itu."
            if triggered else "Tidak ada peniruan brand yang terdeteksi."
        ),
    )


def non_standard_port(n: NormalizedURL) -> RuleResult:
    triggered = n.port is not None and n.port not in (80, 443)
    return RuleResult(
        name="non_standard_port",
        triggered=triggered,
        weight=10,
        explanation=(
            f"Memakai port tidak standar ({n.port}); situs publik biasanya 80/443."
            if triggered else "Port standar atau tidak ditentukan."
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
            "Ada URL lain tertanam di path/query (pola redirect); sering dipakai "
            "untuk mengalihkan korban."
            if triggered else "Tidak ada URL tertanam."
        ),
    )