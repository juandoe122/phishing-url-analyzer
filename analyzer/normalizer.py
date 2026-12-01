"""Step 1: ubah URL mentah jadi representasi yang konsisten."""
import ipaddress
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

import tldextract

# suffix_list_urls=() -> pakai snapshot bawaan, tidak download apa pun
_extract = tldextract.TLDExtract(suffix_list_urls=())


class InvalidURLError(ValueError):
    """URL tidak bisa diparse."""


@dataclass
class NormalizedURL:
    original: str
    url: str                 # bentuk normal, dipakai untuk blacklist exact match
    scheme: str
    host: str                # lowercase, punycode, tanpa titik di ujung
    port: int | None
    username: str | None     # bagian sebelum '@' (trik phishing)
    path: str
    query: str
    fragment: str
    subdomain: str
    domain: str
    suffix: str
    registered_domain: str   # domain + suffix, kunci untuk blacklist domain
    is_ip: bool
    is_idn: bool             # ada label punycode (xn--)
    had_scheme: bool         # False kalau user tidak menulis http(s)://


def _decode(text: str, max_rounds: int = 3) -> str:
    """Decode percent-encoding berulang (attacker sering double-encode)."""
    for _ in range(max_rounds):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


def normalize(raw: str) -> NormalizedURL:
    if not isinstance(raw, str) or not raw.strip():
        raise InvalidURLError("URL kosong")

    cleaned = raw.strip()
    had_scheme = "://" in cleaned
    if not had_scheme:
        cleaned = "http://" + cleaned

    try:
        parts = urlsplit(cleaned)
        host = parts.hostname      # sudah lowercase, tanpa userinfo dan port
        port = parts.port
    except ValueError as e:
        raise InvalidURLError(f"URL tidak valid: {e}") from e

    if not host:
        raise InvalidURLError("host tidak ditemukan")

    host = host.rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")   # unicode -> punycode
    except UnicodeError as e:
        raise InvalidURLError(f"host tidak valid: {e}") from e

    is_idn = any(label.startswith("xn--") for label in host.split("."))

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        subdomain, domain, suffix, registered = "", host, "", host
    else:
        ext = _extract(host)
        subdomain, domain, suffix = ext.subdomain, ext.domain, ext.suffix
        registered = ext.registered_domain

    path = _decode(parts.path)
    query = _decode(parts.query)
    fragment = _decode(parts.fragment)

    url = f"{parts.scheme}://{host}"
    if port is not None:
        url += f":{port}"
    url += path
    if query:
        url += f"?{query}"
    if fragment:
        url += f"#{fragment}"

    return NormalizedURL(
        original=raw, url=url, scheme=parts.scheme, host=host, port=port,
        username=parts.username, path=path, query=query, fragment=fragment,
        subdomain=subdomain, domain=domain, suffix=suffix,
        registered_domain=registered, is_ip=is_ip, is_idn=is_idn,
        had_scheme=had_scheme,
    )