from analyzer.engine import analyze
from analyzer.heuristics import ALL_RULES
from analyzer.heuristics.host import (
    many_subdomains, punycode, suspicious_tld, url_shortener,
)
from analyzer.heuristics.lexical import many_hyphens
from analyzer.heuristics.structural import (
    brand_impersonation, embedded_url, non_standard_port,
)
from analyzer.normalizer import normalize
import pytest


def test_at_least_12_rules():
    assert len(ALL_RULES) >= 12


def test_many_hyphens():
    assert many_hyphens(normalize("http://secure-login-verify-account.com/")).triggered
    assert not many_hyphens(normalize("https://my-site.com/")).triggered


def test_many_subdomains():
    assert many_subdomains(normalize("http://a.b.c.example.com/")).triggered
    assert not many_subdomains(normalize("https://www.mail.example.com/")).triggered
    assert not many_subdomains(normalize("http://192.168.1.1/")).triggered


def test_suspicious_tld():
    assert suspicious_tld(normalize("http://example.xyz/")).triggered
    assert not suspicious_tld(normalize("https://example.com/")).triggered
    assert not suspicious_tld(normalize("https://example.co.uk/")).triggered


def test_punycode():
    assert punycode(normalize("http://münchen.de")).triggered
    assert not punycode(normalize("https://example.com/")).triggered


def test_url_shortener():
    assert url_shortener(normalize("http://bit.ly/abc")).triggered
    assert not url_shortener(normalize("https://example.com/")).triggered


def test_brand_in_subdomain_triggered():
    r = brand_impersonation(normalize("http://paypal.com.secure-login.xyz/"))
    assert r.triggered
    assert "paypal" in r.explanation


def test_brand_in_domain_with_suffix_word_triggered():
    assert brand_impersonation(normalize("http://paypal-support.com/")).triggered


def test_real_brand_domain_not_triggered():
    assert not brand_impersonation(normalize("https://www.paypal.com/signin")).triggered
    assert not brand_impersonation(normalize("https://support.apple.com/")).triggered


def test_brand_as_substring_not_triggered():
    assert not brand_impersonation(normalize("https://applepie.com/")).triggered


def test_brand_in_path_not_checked():
    assert not brand_impersonation(normalize("https://example.com/paypal")).triggered


def test_non_standard_port():
    assert non_standard_port(normalize("http://example.com:8080/")).triggered
    assert not non_standard_port(normalize("https://example.com:443/")).triggered
    assert not non_standard_port(normalize("https://example.com/")).triggered


def test_embedded_url():
    assert embedded_url(normalize("http://example.com/go?url=http://evil.com")).triggered
    assert not embedded_url(normalize("https://example.com/about")).triggered


def test_full_phishing_example():
    report = analyze("http://paypal.com.secure-login.xyz/verify/account")
    names = [r["name"] for r in report["reasons"]]
    assert "brand_impersonation" in names
    assert "suspicious_tld" in names
    # brand 25 + keywords 15 + tld 10 + no_https 10
    assert report["score"] == 60
    assert report["verdict"] == "Suspicious"

def test_brand_on_wrong_registered_domain_triggered():
    for url in (
        "https://www.roblox.com.et/users/1/profile",
        "http://roblox.ly/x",
        "https://wvvw--roblox.com/users/1/profile",
        "http://paypal.xyz/login",
    ):
        assert brand_impersonation(normalize(url)).triggered, url


def test_official_brand_domains_not_triggered():
    for url in (
        "https://www.roblox.com/users/1/profile",
        "https://create.roblox.com/",
        "https://user.github.io/",
        "https://mail.google.com/",
    ):
        assert not brand_impersonation(normalize(url)).triggered, url


@pytest.mark.xfail(strict=True, reason="misspelled brands (typosquatting) are not detected")
def test_misspelled_brand_not_detected_yet():
    assert brand_impersonation(normalize("https://robiox.com.gr/users/1/profile")).triggered