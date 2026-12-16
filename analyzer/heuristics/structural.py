import re

from analyzer.normalizer import NormalizedURL

from .base import RuleResult

# brand -> its official registered domains. The brand name appearing on any OTHER
# registered domain (roblox.com.et, paypal.xyz, ...) is treated as impersonation.
# Regional domains of a brand (e.g. google.fr) must be added here to avoid false positives.
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me"),
    "google": ("google.com", "google.co.id", "google.co.uk", "withgoogle.com"),
    "apple": ("apple.com", "icloud.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "microsoftonline.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.de", "amazon.co.jp",
               "amazon.in", "amazon.com.au"),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "netflix": ("netflix.com",),
    "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "linkedin": ("linkedin.com",),
    "twitter": ("twitter.com",),
    "dropbox": ("dropbox.com",),
    "ebay": ("ebay.com", "ebay.co.uk"),
    "github": ("github.com", "github.io"),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "dhl": ("dhl.com", "dhl.de"),
    "fedex": ("fedex.com",),
    "bca": ("bca.co.id",),
    "mandiri": ("mandiri.co.id", "bankmandiri.co.id"),
    "shopee": ("shopee.co.id", "shopee.com", "shopee.sg", "shopee.ph",
               "shopee.vn", "shopee.com.my", "shopee.co.th", "shopee.tw"),
    "tokopedia": ("tokopedia.com",),
    "roblox": ("roblox.com",),
    "discord": ("discord.com", "discord.gg", "discordapp.com"),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "metamask": ("metamask.io",),
    "spotify": ("spotify.com",),
    "telegram": ("telegram.org", "t.me"),
    "tiktok": ("tiktok.com",),
}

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
    """Detect brand names embedded in unrelated domains."""

    found: list[str] = []

    if not n.is_ip:
        tokens = _tokens(n.subdomain) | _tokens(n.domain)

        for brand, official in BRANDS.items():

            # Official domains should never trigger impersonation.
            if n.registered_domain in official:
                continue

            # Exact match: paypal-secure-login.com
            exact_match = brand in tokens

            # Embedded match: paypalsecurelogin.com
            # Only use prefix/suffix matching for brands
            # with at least 4 characters to reduce false positives.
            embedded_match = (
                len(brand) >= 4
                and any(
                    token.startswith(brand) or token.endswith(brand)
                    for token in tokens
                )
            )

            if exact_match or embedded_match:
                found.append(brand)

    triggered = bool(found)

    return RuleResult(
        name="brand_impersonation",
        triggered=triggered,
        weight=25,
        explanation=(
            f"Contains the brand name '{found[0]}' but the actual domain is "
            f"'{n.registered_domain}', which is not one of that brand's official domains."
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