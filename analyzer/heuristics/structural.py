from analyzer.normalizer import NormalizedURL

from .base import RuleResult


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